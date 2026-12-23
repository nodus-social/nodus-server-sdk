//! Public reads over HTTPS, signed when a key is configured.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use chrono::Utc;
use serde_json::Value;
use url::Url;

use crate::signing::HttpSigner;
use nodus_activitypub_core::actor::link;
use nodus_activitypub_core::{Actor, Collection, CollectionPage, Error, Note};

/// Maximum permitted HTTP response body size (4 MiB).
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// A read-only ActivityPub client.
#[derive(Debug, Clone)]
pub struct ActivityPub {
    client: reqwest::Client,
    signer: Option<HttpSigner>,
}

impl Default for ActivityPub {
    fn default() -> Self {
        Self::new()
    }
}

/// The `reqwest` client builder every default `ActivityPub` client is built from.
///
/// The timeout, the disabled automatic redirects, and [`SafeDnsResolver`] are installed here so
/// no constructor can produce a client that silently lacks them. Redirects are followed by
/// [`ActivityPub::get`] instead, which re-validates and re-signs every hop.
fn hardened_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .user_agent("nodus-activitypub/0.1")
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SafeDnsResolver))
}

impl ActivityPub {
    /// A client with a short timeout, an ActivityPub accept header, and SSRF protections.
    ///
    /// # Panics
    /// Panics when the hardened client cannot be built. There is no unhardened fallback: see
    /// [`ActivityPub::try_new`] to handle the failure instead.
    #[must_use]
    pub fn new() -> Self {
        Self::try_new().expect("hardened ActivityPub client must build; refusing to disable SSRF, redirect, and timeout guards")
    }

    /// Like [`ActivityPub::new`], but reports a hardened client build failure.
    ///
    /// # Errors
    /// [`Error::Transport`] when `reqwest` cannot build the hardened client.
    pub fn try_new() -> Result<Self, Error> {
        Self::from_builder(hardened_client_builder())
    }

    fn from_builder(builder: reqwest::ClientBuilder) -> Result<Self, Error> {
        let client = builder.build().map_err(|error| {
            Error::Transport(format!(
                "failed to build hardened ActivityPub client: {error}"
            ))
        })?;
        Ok(Self {
            client,
            signer: None,
        })
    }

    /// Construct an ActivityPub client using an existing `reqwest::Client`.
    ///
    /// The client is used as-is: unlike [`ActivityPub::new`], the SSRF resolver, the disabled
    /// automatic redirects, and the timeout are not applied. A client that follows redirects on
    /// its own replays the first hop's `Host` and `Signature` to the redirect target, so build it
    /// with `reqwest::redirect::Policy::none()`. Prefer [`ActivityPub::new`] or
    /// [`ActivityPub::try_new`].
    #[must_use]
    pub fn from_client(client: reqwest::Client) -> Self {
        Self {
            client,
            signer: None,
        }
    }

    /// Sign every outbound request with `signer`.
    #[must_use]
    pub fn with_signer(mut self, signer: HttpSigner) -> Self {
        self.signer = Some(signer);
        self
    }

    /// Read `url` as JSON, following redirects one validated, freshly signed hop at a time.
    ///
    /// A signature covers the hop's own `Host` and `(request-target)`, so a redirect target has to
    /// be signed for the target, never replayed from the hop before it.
    async fn get(&self, url: &str) -> Result<Value, Error> {
        Ok(self.get_with_final(url).await?.0)
    }

    /// Like [`Self::get`], and also returns the URL the document was finally served from.
    ///
    /// Callers that bind a document's identity to its address (an actor's `id`) must compare
    /// against the final hop's URL: a validated redirect chain is part of fetching the address,
    /// and the document is what the last hop answered with.
    async fn get_with_final(&self, url: &str) -> Result<(Value, Url), Error> {
        check(url)?;
        let mut current = Url::parse(url).map_err(|_| Error::Url(redacted_url(url)))?;
        let mut hops = 0;
        loop {
            let response = self.send_get(&current).await?;
            let status = response.status();
            let Some(next) = redirect_target(&current, status, response.headers())? else {
                if !status.is_success() {
                    return Err(Error::Status {
                        status: status.as_u16(),
                        url: current.to_string(),
                    });
                }
                let value = read_json_limited(response, MAX_RESPONSE_BYTES).await?;
                return Ok((value, current));
            };
            validate_redirect(&next, hops).map_err(|reason| {
                Error::Transport(format!("{reason}: {}", redacted_url(next.as_str())))
            })?;
            hops += 1;
            current = next;
        }
    }

    /// Send one GET for `url`, signed for `url` when a signer is configured.
    async fn send_get(&self, url: &Url) -> Result<reqwest::Response, Error> {
        let mut request = self
            .client
            .get(url.clone())
            .header("accept", "application/activity+json, application/ld+json");
        if let Some(signer) = &self.signer {
            let headers = signer
                .sign("GET", url, None, Utc::now())
                .map_err(|error| Error::Transport(format!("request signing failed: {error}")))?;
            request = headers.apply(request);
        }
        request
            .send()
            .await
            .map_err(|error| Error::Transport(error.to_string()))
    }

    /// Resolve `user@host` to its actor URL.
    ///
    /// The returned URL is bound to the queried handle: the WebFinger document must name that
    /// account in `subject`, and its ActivityPub `self` link must be a public HTTPS URL on the
    /// queried origin. A server answering for `alice@evil.example` therefore cannot point at
    /// another instance's actor.
    ///
    /// # Errors
    /// [`Error::Handle`] for a malformed handle, [`Error::NoActor`] when WebFinger has no
    /// ActivityPub link, [`Error::Url`] when that link is not a public HTTPS URL, and
    /// [`Error::Object`] when the document is not bound to the queried account and origin.
    pub async fn webfinger(&self, acct: &str) -> Result<String, Error> {
        let handle = acct.strip_prefix('@').unwrap_or(acct);
        let (user, host) = handle
            .split_once('@')
            .filter(|(user, host)| !user.is_empty() && !host.is_empty())
            .ok_or_else(|| Error::Handle(acct.to_owned()))?;
        validate_webfinger_host(host).map_err(|()| Error::Handle(acct.to_owned()))?;
        let resource = format!("acct:{user}@{host}");
        let url = format!(
            "https://{host}/.well-known/webfinger?resource={}",
            urlencoding::encode(&resource)
        );
        let value = self.get(&url).await?;
        webfinger_actor_url(acct, &resource, host, &value)
    }

    /// Read an actor by handle.
    ///
    /// The handle, the WebFinger document, and the actor document are all bound together: see
    /// [`ActivityPub::webfinger`] and [`ActivityPub::actor_url`]. The resolved actor id must
    /// also stay on the WebFinger self link's origin: a same-origin canonical redirect
    /// (`/@alice` to `/users/alice`) binds, while a cross-origin redirect to another instance's
    /// actor is rejected so a handle cannot be made to name a foreign identity.
    ///
    /// # Errors
    /// Propagates WebFinger, transport, and object errors; [`Error::Object`] when the resolved
    /// actor id is on another origin than the WebFinger self link.
    pub async fn actor(&self, acct: &str) -> Result<Actor, Error> {
        let url = self.webfinger(acct).await?;
        let actor = self.actor_url(&url).await?;
        let requested = Url::parse(&url).map_err(|_| Error::Url(url.clone()))?;
        let fetched = Url::parse(&actor.id)
            .map_err(|_| Error::Object(format!("actor id {} is not a URL", actor.id)))?;
        if requested.origin() != fetched.origin() {
            return Err(Error::Object(format!(
                "actor id {} is not on the WebFinger origin {url}",
                actor.id
            )));
        }
        Ok(actor)
    }

    /// Read an actor by actor URL.
    ///
    /// The actor document's `id` must equal the URL it was finally served from (after validated,
    /// freshly signed redirects): a document whose id names another actor is rejected, so its
    /// key and identity cannot be attributed to the requested actor. A redirect chain that ends
    /// at the canonical actor URL (`/@alice` to `/users/alice`) still binds, because the final
    /// hop is where the document was fetched from.
    ///
    /// # Errors
    /// Propagates transport and object errors; [`Error::Object`] when the actor id and the final
    /// fetched URL disagree.
    pub async fn actor_url(&self, url: &str) -> Result<Actor, Error> {
        let (value, fetched) = self.get_with_final(url).await?;
        bind_actor_id(fetched.as_str(), Actor::from_json(&value)?)
    }

    /// Read a collection header.
    ///
    /// # Errors
    /// Propagates transport and object errors.
    pub async fn collection(&self, url: &str) -> Result<Collection, Error> {
        Collection::from_json(&self.get(url).await?)
    }

    /// Read a collection page.
    ///
    /// # Errors
    /// Propagates transport and object errors.
    pub async fn page(&self, url: &str) -> Result<CollectionPage, Error> {
        CollectionPage::from_json(&self.get(url).await?)
    }

    /// Read the first page of an actor's outbox.
    ///
    /// # Errors
    /// [`Error::Object`] when the actor publishes no outbox.
    pub async fn outbox(&self, actor: &Actor) -> Result<CollectionPage, Error> {
        let url = actor
            .outbox
            .as_deref()
            .ok_or_else(|| Error::Object("actor has no outbox".to_owned()))?;
        self.first_page(url).await
    }

    /// Read the first page of a collection, following `first` when needed.
    ///
    /// # Errors
    /// Propagates transport and object errors.
    pub async fn first_page(&self, url: &str) -> Result<CollectionPage, Error> {
        let value = self.get(url).await?;
        if let Some(page) = inline_page(&value)? {
            return Ok(page);
        }
        let collection = Collection::from_json(&value)?;
        match collection.first {
            Some(first) => self.page(&first).await,
            None => Ok(CollectionPage {
                items: Vec::new(),
                next: None,
                total_items: collection.total_items,
            }),
        }
    }

    /// Read a note by URL.
    ///
    /// # Errors
    /// Propagates transport and object errors.
    pub async fn note(&self, url: &str) -> Result<Note, Error> {
        Note::from_json(&self.get(url).await?)
    }

    /// Read the reply collection of a note, one page.
    ///
    /// # Errors
    /// [`Error::Object`] when the note has no replies collection.
    pub async fn replies(&self, note: &Note) -> Result<CollectionPage, Error> {
        let url = note
            .replies
            .as_deref()
            .ok_or_else(|| Error::Object("note has no replies collection".to_owned()))?;
        self.first_page(url).await
    }
}

/// The actor URL a WebFinger document names for a validated handle.
///
/// A WebFinger server speaks only for its own accounts on its own origin, so the document must
/// name the queried account in `subject` and its ActivityPub `self` link must be a public HTTPS
/// URL on the queried origin. Anything else lets a server answering for `alice@evil.example`
/// hand out another instance's actor.
fn webfinger_actor_url(
    acct: &str,
    resource: &str,
    host: &str,
    document: &Value,
) -> Result<String, Error> {
    let subject = document
        .get("subject")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Object(format!("webfinger for {acct} names no subject")))?;
    if !subject.eq_ignore_ascii_case(resource) && !is_same_origin(subject, host) {
        return Err(Error::Object(format!(
            "webfinger for {acct} is subject {subject}"
        )));
    }
    let href = document
        .get("links")
        .and_then(Value::as_array)
        .and_then(|links| {
            links.iter().find(|link| {
                link.get("rel").and_then(Value::as_str) == Some("self")
                    && link
                        .get("type")
                        .and_then(Value::as_str)
                        .is_some_and(is_activitypub_media_type)
            })
        })
        .and_then(|link| link.get("href"))
        .and_then(Value::as_str)
        .ok_or_else(|| Error::NoActor(acct.to_owned()))?;
    check(href)?;
    if !is_same_origin(href, host) {
        return Err(Error::Object(format!(
            "webfinger for {acct} names {href}, which is not on {host}"
        )));
    }
    Ok(href.to_owned())
}

/// Whether a WebFinger `self` link type carries an ActivityPub actor document.
///
/// Only `application/activity+json` and `application/ld+json` with the ActivityStreams profile
/// qualify; another type, including plain `application/ld+json`, does not name an actor.
fn is_activitypub_media_type(kind: &str) -> bool {
    let mut parameters = kind.split(';');
    let media_type = parameters.next().unwrap_or_default().trim();
    if media_type.eq_ignore_ascii_case("application/activity+json") {
        return true;
    }
    media_type.eq_ignore_ascii_case("application/ld+json")
        && parameters.any(|parameter| {
            parameter.split_once('=').is_some_and(|(name, value)| {
                name.trim().eq_ignore_ascii_case("profile")
                    && value
                        .trim()
                        .trim_matches('"')
                        .split_whitespace()
                        .any(|profile| {
                            profile
                                .trim_end_matches('/')
                                .eq_ignore_ascii_case("https://www.w3.org/ns/activitystreams")
                        })
            })
        })
}

/// Whether `url` is served by the origin of a validated WebFinger `host`.
///
/// Scheme, host, and port are compared, so an explicit `:443` is the same origin while another
/// host, a subdomain, or another port is not.
fn is_same_origin(url: &str, host: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    Url::parse(&format!("https://{host}/")).is_ok_and(|origin| parsed.origin() == origin.origin())
}

/// Require the actor document's id to equal the URL it was fetched from.
fn bind_actor_id(url: &str, actor: Actor) -> Result<Actor, Error> {
    if actor.id != url {
        return Err(Error::Object(format!(
            "actor id {} does not match fetched URL {url}",
            actor.id
        )));
    }
    Ok(actor)
}

/// Validate that a host string in a WebFinger handle is a valid, publicly routable domain or IP.
///
/// Ports, slashes, backslashes, query parameters, fragments, userinfo `@`, whitespace, and private
/// destinations are rejected.
fn validate_webfinger_host(host: &str) -> Result<(), ()> {
    if host.is_empty()
        || host.contains(|c: char| {
            c == '/'
                || c == '\\'
                || c == '?'
                || c == '#'
                || c == ':'
                || c == '@'
                || c.is_whitespace()
        })
    {
        return Err(());
    }
    let parsed = url::Host::parse(host).map_err(|_| ())?;
    match parsed {
        url::Host::Domain(domain) if !is_disallowed_domain(&domain) => Ok(()),
        url::Host::Ipv4(v4) if !is_disallowed_ipv4(v4) => Ok(()),
        url::Host::Ipv6(v6) if !is_disallowed_ipv6(v6) => Ok(()),
        _ => Err(()),
    }
}

/// Whether an IPv4 address belongs to a loopback, private, link-local, broadcast, multicast,
/// or reserved range.
fn is_disallowed_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_loopback() // 127.0.0.0/8 (RFC 1122)
        || v4.is_private() // 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918)
        || v4.is_link_local() // 169.254.0.0/16 (RFC 3927)
        || v4.is_unspecified() // 0.0.0.0 (RFC 1122)
        || v4.is_broadcast() // 255.255.255.255 (RFC 919)
        || v4.is_multicast() // 224.0.0.0/4 (RFC 5771)
        || octets[0] == 0 // 0.0.0.0/8 Current network (RFC 1122)
        || (octets[0] == 100 && (octets[1] & 0xc0) == 64) // 100.64.0.0/10 Shared address space / CGNAT (RFC 6598)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) // 192.0.0.0/24 IETF Protocol Assignments (RFC 6890)
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2) // 192.0.2.0/24 TEST-NET-1 (RFC 5737)
        || (octets[0] == 198 && (octets[1] & 0xfe) == 18) // 198.18.0.0/15 Benchmarking (RFC 2544)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100) // 198.51.100.0/24 TEST-NET-2 (RFC 5737)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113) // 203.0.113.0/24 TEST-NET-3 (RFC 5737)
        || octets[0] >= 240 // 240.0.0.0/4 Reserved (Class E) (RFC 1112)
}

/// Whether an IPv6 address belongs to a loopback, unique local, link-local, multicast,
/// or reserved range, including transition prefixes that embed an IPv4 address.
fn is_disallowed_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4() {
        if is_disallowed_ipv4(v4) {
            return true;
        }
    }
    let segments = v6.segments();
    // 64:ff9b::/96 IPv4/IPv6 translation (RFC 6052)
    if segments[0] == 0x0064
        && segments[1] == 0xff9b
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
        && segments[5] == 0
    {
        let octets = v6.octets();
        let v4 = Ipv4Addr::new(octets[12], octets[13], octets[14], octets[15]);
        if is_disallowed_ipv4(v4) {
            return true;
        }
    }
    v6.is_loopback() // ::1 (RFC 4291)
        || v6.is_unspecified() // :: (RFC 4291)
        || v6.is_multicast() // ff00::/8 (RFC 4291)
        // Unique Local Address fc00::/7 (RFC 4193)
        || (segments[0] & 0xfe00) == 0xfc00
        // Link-Local Unicast fe80::/10 (RFC 4291)
        || (segments[0] & 0xffc0) == 0xfe80
        // Site-Local Unicast fec0::/10 (deprecated, RFC 3879)
        || (segments[0] & 0xffc0) == 0xfec0
        // Documentation 2001:db8::/32 (RFC 3849)
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        // Benchmarking 2001:2::/48 (RFC 5180)
        || (segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0)
        // Teredo 2001::/32 (RFC 4380)
        || (segments[0] == 0x2001 && segments[1] == 0x0000)
        // 6to4 2002::/16 embeds an arbitrary IPv4 address (RFC 3056)
        || segments[0] == 0x2002
        // Local-Use IPv4/IPv6 Translation 64:ff9b:1::/48 (RFC 8215)
        || (segments[0] == 0x0064 && segments[1] == 0xff9b && segments[2] == 0x0001)
        // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
        || (segments[0] == 0
            && segments[1] == 0
            && segments[2] == 0
            && segments[3] == 0
            && segments[4] == 0xffff
            && segments[5] == 0)
        // Discard prefix 100::/64 (RFC 6666)
        || segments[0] == 0x0100
}

/// Whether an IP address is disallowed.
fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

/// Whether a domain name points to a local, loopback, or private destination.
fn is_disallowed_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.');
    if d.is_empty() {
        return true;
    }
    d.eq_ignore_ascii_case("localhost")
        || d.to_ascii_lowercase().ends_with(".localhost")
        || d.eq_ignore_ascii_case("local")
        || d.to_ascii_lowercase().ends_with(".local")
        || d.eq_ignore_ascii_case("internal")
        || d.to_ascii_lowercase().ends_with(".internal")
}

/// Check if a parsed URL host is allowed.
fn check_url_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Domain(domain) => !is_disallowed_domain(domain),
        url::Host::Ipv4(v4) => !is_disallowed_ipv4(*v4),
        url::Host::Ipv6(v6) => !is_disallowed_ipv6(*v6),
    }
}

/// A URL with any userinfo removed, so a rejected URL cannot echo credentials into an error.
///
/// Credentials in a URL are never accepted, and the error string may be logged or shown to a
/// caller, so the password and username must be stripped before the URL is formatted.
fn redacted_url(url: &str) -> String {
    if let Ok(mut parsed) = Url::parse(url) {
        if parsed.set_password(None).is_ok() && parsed.set_username("").is_ok() {
            return parsed.to_string();
        }
    }
    if url.contains('@') {
        "<credentials redacted>".to_owned()
    } else {
        url.to_owned()
    }
}

/// Validate that a URL is an absolute HTTPS URL pointing to a publicly routable destination
/// without userinfo credentials.
///
/// # Errors
/// [`Error::Url`] if the URL is malformed, carries userinfo, is not HTTPS, lacks a host, or
/// points to a loopback, private, link-local, unspecified, or local destination.
pub fn check(url: &str) -> Result<(), Error> {
    let parsed = Url::parse(url).map_err(|_| Error::Url(redacted_url(url)))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(Error::Url(redacted_url(url)));
    }
    if parsed.scheme() != "https" {
        return Err(Error::Url(redacted_url(url)));
    }
    match parsed.host() {
        Some(ref host) if check_url_host(host) => Ok(()),
        _ => Err(Error::Url(redacted_url(url))),
    }
}

/// The URL a redirect response points at, or `None` when `status` is not a redirect status.
///
/// `Location` is resolved against `current`, so a relative target stays on the current origin. A
/// redirect that carries no usable `Location` yields `None`, and the caller reports the status
/// itself as the failure.
fn redirect_target(
    current: &Url,
    status: reqwest::StatusCode,
    headers: &reqwest::header::HeaderMap,
) -> Result<Option<Url>, Error> {
    if !matches!(
        status,
        reqwest::StatusCode::MOVED_PERMANENTLY
            | reqwest::StatusCode::FOUND
            | reqwest::StatusCode::SEE_OTHER
            | reqwest::StatusCode::TEMPORARY_REDIRECT
            | reqwest::StatusCode::PERMANENT_REDIRECT
    ) {
        return Ok(None);
    }
    let Some(location) = headers.get(reqwest::header::LOCATION) else {
        return Ok(None);
    };
    let location = location.to_str().map_err(|_| {
        Error::Transport(format!(
            "redirect Location from {current} is not valid text"
        ))
    })?;
    current.join(location).map(Some).map_err(|_| {
        Error::Transport(format!(
            "redirect Location {:?} from {current} is not a URL",
            redacted_url(location)
        ))
    })
}

/// Validate a redirect URL and hop count.
pub(crate) fn validate_redirect(url: &Url, previous_count: usize) -> Result<(), &'static str> {
    if previous_count >= 10 {
        return Err("too many redirects");
    }
    if url.scheme() != "https" {
        return Err("redirect to non-https URL is forbidden");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("redirect to URL with credentials is forbidden");
    }
    match url.host() {
        Some(ref host) if check_url_host(host) => Ok(()),
        Some(_) => Err("redirect to private or local destination is forbidden"),
        None => Err("redirect URL missing host"),
    }
}

/// Validate resolved socket addresses from DNS lookup.
pub(crate) fn validate_resolved_addrs(
    addrs: Vec<SocketAddr>,
) -> Result<Vec<SocketAddr>, &'static str> {
    if addrs.is_empty() {
        return Err("SSRF protection: no IP addresses found");
    }
    for addr in &addrs {
        if is_disallowed_ip(addr.ip()) {
            return Err("SSRF protection: host resolved to private or local IP address");
        }
    }
    Ok(addrs)
}

type ResolveError = Box<dyn std::error::Error + Send + Sync>;

fn ssrf_error(message: &'static str) -> ResolveError {
    Box::new(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        message,
    ))
}

/// Strip the brackets that URL hosts use to delimit IPv6 literals.
fn unbracket_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

/// Resolve `host` to validated public socket addresses.
///
/// Forbidden domains and IP literals are rejected before `lookup` is polled, and `lookup` must
/// resolve off the async runtime so a stalled DNS server cannot block worker threads.
async fn resolve_host<F>(host: &str, lookup: F) -> Result<Vec<SocketAddr>, ResolveError>
where
    F: Future<Output = std::io::Result<Vec<SocketAddr>>>,
{
    if is_disallowed_domain(host) {
        return Err(ssrf_error("SSRF protection: domain is forbidden"));
    }
    if let Ok(ip) = unbracket_host(host).parse::<IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err(ssrf_error("SSRF protection: IP address is forbidden"));
        }
    }
    let addrs = lookup.await.map_err(|e| Box::new(e) as ResolveError)?;
    validate_resolved_addrs(addrs).map_err(ssrf_error)
}

/// A custom DNS resolver for reqwest that blocks private, loopback, link-local, and unspecified IPs.
#[derive(Clone, Default, Debug)]
pub(crate) struct SafeDnsResolver;

impl reqwest::dns::Resolve for SafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = unbracket_host(name.as_str()).to_string();
        Box::pin(async move {
            let addrs = resolve_host(&host, async {
                tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map(Iterator::collect::<Vec<SocketAddr>>)
            })
            .await?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Read and parse a JSON response body without exceeding `max_bytes`.
async fn read_json_limited(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Value, Error> {
    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let content_length = response.content_length();
    if let Some(len) = content_length.filter(|&len| len > max_u64) {
        return Err(Error::Transport(format!(
            "response body of {len} bytes exceeds {max_bytes} byte limit"
        )));
    }

    let initial_cap = content_length
        .and_then(|len| usize::try_from(len).ok())
        .map_or(0, |len| len.min(64 * 1024).min(max_bytes));
    let mut body = Vec::with_capacity(initial_cap);

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| Error::Transport(error.to_string()))?
    {
        if chunk.len() > max_bytes - body.len() {
            return Err(Error::Transport(format!(
                "response body exceeded {max_bytes} byte limit"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    serde_json::from_slice(&body).map_err(|error| Error::Transport(error.to_string()))
}

/// The page a collection response carries inline, when it embeds its first page.
///
/// Mastodon's `Note.replies` embeds `first` as a `CollectionPage` object whose `items` and
/// `next` live in the collection response itself, sometimes without an `id` for `link` to
/// follow. Reading that embedded page before treating `first` as a URL keeps its members and
/// cursor instead of dropping them or fetching a page that is already present.
fn inline_page(value: &Value) -> Result<Option<CollectionPage>, Error> {
    let inline = if has_members(value) {
        Some(value)
    } else {
        value.get("first").filter(|first| has_members(first))
    };
    inline.map(CollectionPage::from_json).transpose()
}

/// Whether `value` carries collection members inline.
fn has_members(value: &Value) -> bool {
    value.get("orderedItems").is_some() || value.get("items").is_some()
}

/// The URL a note object points at, when callers only have a page.
#[must_use]
pub fn note_url(value: &Value) -> Option<String> {
    link(value.get("url")).or_else(|| link(value.get("id")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_new_builds_client_with_manual_redirects_and_timeout() {
        let client = ActivityPub::try_new().expect("hardened client must build");
        let debug = format!("{client:?}");
        assert!(
            debug.contains("Policy(None)"),
            "expected the hardened client to leave redirects to the signed redirect loop, got: {debug}"
        );
        assert!(
            debug.contains("15s"),
            "expected the 15s request timeout on the built client, got: {debug}"
        );
        assert!(
            debug.contains("nodus-activitypub/0.1"),
            "expected the user agent header on the built client, got: {debug}"
        );

        let default_client = ActivityPub::default();
        assert_eq!(
            format!("{default_client:?}"),
            debug,
            "Default must construct the same hardened client as try_new"
        );
    }

    #[test]
    fn client_build_failure_is_reported_instead_of_defaulting() {
        // An invalid user agent makes reqwest fail at build time; the failure must surface as an
        // error rather than silently substituting an unhardened `reqwest::Client::default()`.
        let failing = hardened_client_builder().user_agent("bad\nagent");
        let err = ActivityPub::from_builder(failing)
            .expect_err("a failed build must not produce a client");
        assert!(
            matches!(&err, Error::Transport(message) if message.contains("hardened ActivityPub client")),
            "expected Transport error naming the hardened client, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn hardened_client_builder_installs_ssrf_resolver() {
        // The SSRF resolver rejects forbidden hosts before any lookup, so this request fails
        // without touching the network.
        let client = hardened_client_builder()
            .build()
            .expect("hardened client must build");
        let error = client
            .get("https://localhost/actor")
            .send()
            .await
            .expect_err("SSRF guard must reject localhost");
        let mut chain = Vec::new();
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
        while let Some(current) = source {
            chain.push(current.to_string());
            source = current.source();
        }
        let joined = chain.join(": ");
        assert!(
            joined.contains("SSRF protection"),
            "expected the SSRF resolver error, got: {joined}"
        );
    }

    #[test]
    fn check_rejects_non_https() {
        let bad_urls = [
            "http://example.com/actor",
            "http://127.0.0.1:8091/healthz",
            "http://169.254.169.254/latest/meta-data",
            "ftp://example.com/actor",
            "file:///etc/passwd",
            "gopher://evil.com/",
            "//example.com/actor",
            "",
            "not a url",
        ];
        for url in bad_urls {
            assert!(
                check(url).is_err(),
                "expected check to reject non-https URL: {url}"
            );
        }
    }

    #[test]
    fn check_rejects_loopback_and_private_ips() {
        let bad_ips = [
            // IPv4 loopback
            "https://127.0.0.1/actor",
            "https://127.0.0.2:8443/actor",
            "https://127.255.255.255/actor",
            "https://0x7f000001/actor",
            "https://2130706433/actor",
            // IPv4 private RFC 1918
            "https://10.0.0.1/actor",
            "https://10.255.255.255/actor",
            "https://172.16.0.1/actor",
            "https://172.31.255.255/actor",
            "https://192.168.0.1/actor",
            "https://192.168.1.1/actor",
            // IPv4 link-local RFC 3927
            "https://169.254.169.254/latest/meta-data",
            "https://169.254.1.1/actor",
            // IPv4 unspecified and broadcast
            "https://0.0.0.0/actor",
            "https://255.255.255.255/actor",
            // IPv4 multicast
            "https://224.0.0.1/actor",
            // IPv4 CGNAT
            "https://100.64.0.1/actor",
            // IPv4 reserved Class E
            "https://240.0.0.1/actor",
            // IPv6 loopback
            "https://[::1]/actor",
            "https://[::1]:8443/actor",
            // IPv6 unspecified
            "https://[::]/actor",
            // IPv6 unique local (ULA)
            "https://[fc00::1]/actor",
            "https://[fd00::1]/actor",
            "https://[fd12:3456:789a::1]/actor",
            // IPv6 link-local
            "https://[fe80::1]/actor",
            // IPv6 multicast
            "https://[ff02::1]/actor",
            // IPv6 documentation
            "https://[2001:db8::1]/actor",
            // IPv4-mapped IPv6
            "https://[::ffff:127.0.0.1]/actor",
            "https://[::ffff:10.0.0.1]/actor",
            "https://[::ffff:169.254.169.254]/actor",
            "https://[::ffff:192.168.1.1]/actor",
            // NAT64 IPv4/IPv6 translation
            "https://[64:ff9b::127.0.0.1]/actor",
            "https://[64:ff9b::10.0.0.1]/actor",
        ];
        for url in bad_ips {
            assert!(
                check(url).is_err(),
                "expected check to reject private/loopback URL: {url}"
            );
        }
    }

    #[test]
    fn check_rejects_ipv6_transition_and_reserved_ranges() {
        let bad_ips = [
            // IPv4-translated ::ffff:0:0:0/96 (RFC 2765)
            "https://[::ffff:0:127.0.0.1]/actor",
            "https://[::ffff:0:93.184.216.34]/actor",
            // Local-use IPv4/IPv6 translation 64:ff9b:1::/48 (RFC 8215)
            "https://[64:ff9b:1::1]/actor",
            "https://[64:ff9b:1:ffff::1]/actor",
            // 6to4 2002::/16 (RFC 3056)
            "https://[2002:7f00:1::1]/actor",
            "https://[2002::1]/actor",
            // Teredo 2001::/32 (RFC 4380)
            "https://[2001::1]/actor",
            // Benchmarking 2001:2::/48 (RFC 5180)
            "https://[2001:2::1]/actor",
            // Deprecated site-local fec0::/10 (RFC 3879)
            "https://[fec0::1]/actor",
            "https://[feff::1]/actor",
        ];
        for url in bad_ips {
            assert!(
                check(url).is_err(),
                "expected check to reject transition/reserved IPv6 URL: {url}"
            );
        }
    }

    #[test]
    fn check_rejects_urls_with_credentials_and_redacts_them() {
        let bad_urls = [
            "https://alice:hunter2@example.com/actor",
            "https://alice@example.com/actor",
            "https://:hunter2@example.com/actor",
            "https://alice:@example.com/actor",
        ];
        for url in bad_urls {
            let err = check(url).expect_err("expected check to reject credentialed URL");
            assert!(matches!(&err, Error::Url(_)), "got {err:?}");
            let message = err.to_string();
            assert!(
                !message.contains("alice") && !message.contains("hunter2"),
                "credentials must not leak into the error: {message}"
            );
        }
        assert!(
            check("https://example.com/@alice").is_ok(),
            "an @ in the path is not userinfo"
        );
    }

    #[test]
    fn check_rejects_localhost_and_internal_domains() {
        let bad_domains = [
            "https://localhost/actor",
            "https://localhost:8443/actor",
            "https://sub.localhost/actor",
            "https://foo.bar.localhost/actor",
            "https://localhost./actor",
            "https://service.local/actor",
            "https://node.internal/actor",
            "https://corp.internal/actor",
        ];
        for url in bad_domains {
            assert!(
                check(url).is_err(),
                "expected check to reject localhost/internal domain: {url}"
            );
        }
    }

    #[test]
    fn check_accepts_valid_public_urls() {
        let good_urls = [
            "https://example.com/actor",
            "https://social.example.org:8443/users/alice",
            "https://sub.domain.example.com/inbox",
            "https://93.184.216.34/actor",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/actor",
            "https://[2001:4860:4860::8888]/actor",
        ];
        for url in good_urls {
            assert!(
                check(url).is_ok(),
                "expected check to accept valid public URL: {url}"
            );
        }
    }

    #[test]
    fn webfinger_rejects_path_query_fragment_port_injection() {
        let bad_hosts = [
            // Exact exploit scenario from issue description
            "target.example/arbitrary/path?foo=bar#",
            "target.example/path",
            "target.example?foo=bar",
            "target.example#fragment",
            "target.example:8443",
            "target.example\\path",
            "target.example@evil.example",
            "target.example/arbitrary",
            "target.example?",
            "target.example#",
            "target.example:",
            "target.example ",
            "target.example\t",
            // Localhost / private IP in WebFinger
            "localhost",
            "foo.localhost",
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "[::1]",
            "",
        ];
        for host in bad_hosts {
            assert!(
                validate_webfinger_host(host).is_err(),
                "expected validate_webfinger_host to reject host: {host}"
            );
        }

        let bad_handles = [
            "user@target.example/arbitrary/path?foo=bar#",
            "user@target.example:8443",
            "user@target.example/path",
            "user@target.example?foo=bar",
            "user@target.example#fragment",
            "user@target.example\\path",
            "user@localhost",
            "user@127.0.0.1",
            "user@10.0.0.1",
            "user@169.254.169.254",
            "user@[::1]",
            "no-at-sign",
            "@no-user",
            "no-host@",
            "",
            "@@",
            "@@user@example.com",
            "user@@example.com",
        ];
        let client = ActivityPub::new();
        for handle in bad_handles {
            let res = block_on(client.webfinger(handle));
            match res {
                Err(Error::Handle(h)) => {
                    assert_eq!(h, handle, "expected handle in error to match input");
                }
                other => panic!("expected Error::Handle for {handle}, got {other:?}"),
            }
        }
    }

    #[test]
    fn webfinger_validates_clean_domains() {
        let good_hosts = [
            "example.com",
            "sub.example.com",
            "mastodon.social",
            "social.test-domain.org",
            "93.184.216.34",
        ];
        for host in good_hosts {
            assert!(
                validate_webfinger_host(host).is_ok(),
                "expected valid host to pass: {host}"
            );
        }
    }

    fn jrd(subject: &str, kind: &str, href: &str) -> Value {
        serde_json::json!({
            "subject": subject,
            "links": [
                {
                    "rel": "http://webfinger.net/rel/profile-page",
                    "type": "text/html",
                    "href": "https://example.test/@alice"
                },
                { "rel": "self", "type": kind, "href": href }
            ]
        })
    }

    #[test]
    fn webfinger_binds_the_self_link_to_the_queried_handle() {
        let document = jrd(
            "acct:alice@example.test",
            "application/activity+json",
            "https://example.test/users/alice",
        );
        let href = webfinger_actor_url(
            "alice@example.test",
            "acct:alice@example.test",
            "example.test",
            &document,
        )
        .expect("a document naming its own origin's actor must resolve");
        assert_eq!(href, "https://example.test/users/alice");
    }

    #[test]
    fn webfinger_rejects_a_self_link_on_another_origin() {
        // A WebFinger server for evil.test answering with victim.test's actor would let the
        // handle `alice@evil.test` be attributed to the victim's identity and key.
        let document = jrd(
            "acct:alice@evil.test",
            "application/activity+json",
            "https://victim.test/users/alice",
        );
        let err = webfinger_actor_url(
            "alice@evil.test",
            "acct:alice@evil.test",
            "evil.test",
            &document,
        )
        .expect_err("cross-origin self link must be rejected");
        assert!(
            matches!(&err, Error::Object(message) if message.contains("is not on evil.test")),
            "expected an origin binding error, got: {err:?}"
        );

        for spoofed in [
            "https://social.evil.test/users/alice",
            "https://evil.test:8443/users/alice",
            "http://evil.test/users/alice",
            "https://127.0.0.1/users/alice",
        ] {
            let document = jrd("acct:alice@evil.test", "application/activity+json", spoofed);
            assert!(
                webfinger_actor_url(
                    "alice@evil.test",
                    "acct:alice@evil.test",
                    "evil.test",
                    &document
                )
                .is_err(),
                "expected {spoofed} to be rejected for host evil.test"
            );
        }
    }

    #[test]
    fn webfinger_rejects_a_subject_naming_another_account() {
        let document = jrd(
            "acct:alice@victim.test",
            "application/activity+json",
            "https://evil.test/users/alice",
        );
        let err = webfinger_actor_url(
            "alice@evil.test",
            "acct:alice@evil.test",
            "evil.test",
            &document,
        )
        .expect_err("a foreign subject must be rejected");
        assert!(
            matches!(&err, Error::Object(message) if message.contains("is subject acct:alice@victim.test")),
            "expected a subject binding error, got: {err:?}"
        );

        let missing = serde_json::json!({
            "links": [{
                "rel": "self",
                "type": "application/activity+json",
                "href": "https://evil.test/users/alice"
            }]
        });
        let err = webfinger_actor_url(
            "alice@evil.test",
            "acct:alice@evil.test",
            "evil.test",
            &missing,
        )
        .expect_err("a document without a subject must be rejected");
        assert!(
            matches!(&err, Error::Object(message) if message.contains("names no subject")),
            "expected a missing subject error, got: {err:?}"
        );
    }

    #[test]
    fn webfinger_accepts_bound_subjects_and_activitypub_media_types() {
        // Account-name case and an actor-URL subject on the queried origin are both bound.
        for subject in [
            "ACCT:Alice@Example.Test",
            "https://example.test/users/alice",
        ] {
            let document = jrd(
                subject,
                "application/activity+json",
                "https://example.test/users/alice",
            );
            assert_eq!(
                webfinger_actor_url(
                    "alice@example.test",
                    "acct:alice@example.test",
                    "example.test",
                    &document
                )
                .expect("bound subject must resolve"),
                "https://example.test/users/alice"
            );
        }

        // The ld+json ActivityStreams profile is the other form an actor self link takes.
        for kind in [
            "application/activity+json",
            "application/activity+json; charset=utf-8",
            "application/ld+json; profile=\"https://www.w3.org/ns/activitystreams\"",
            "application/ld+json; profile=\"https://www.w3.org/ns/activitystreams https://w3id.org/security/v1\"",
        ] {
            let document = jrd(
                "acct:alice@example.test",
                kind,
                "https://example.test/users/alice",
            );
            assert_eq!(
                webfinger_actor_url(
                    "alice@example.test",
                    "acct:alice@example.test",
                    "example.test",
                    &document
                )
                .unwrap_or_else(|error| panic!("{kind} must name an actor: {error}")),
                "https://example.test/users/alice"
            );
        }
    }

    #[test]
    fn webfinger_only_follows_activitypub_self_links() {
        // The previous `contains("activity")` test accepted any type with the word in it and
        // rejected nothing that merely resembled one.
        for kind in [
            "text/html",
            "application/json",
            "application/ld+json",
            "application/x-activity-stream",
            "application/ld+json; profile=\"https://example.test/profile\"",
        ] {
            assert!(
                !is_activitypub_media_type(kind),
                "{kind} must not be followed as an actor document"
            );
            let document = jrd(
                "acct:alice@example.test",
                kind,
                "https://example.test/users/alice",
            );
            let err = webfinger_actor_url(
                "alice@example.test",
                "acct:alice@example.test",
                "example.test",
                &document,
            )
            .expect_err("a non-activitypub self link must not resolve an actor");
            assert!(
                matches!(err, Error::NoActor(_)),
                "expected NoActor for {kind}, got: {err:?}"
            );
        }
    }

    #[test]
    fn bind_actor_id_requires_the_actor_id_to_match_the_fetched_url() {
        let actor = Actor::from_json(&serde_json::json!({
            "id": "https://victim.test/users/alice",
            "type": "Person",
            "preferredUsername": "alice",
            "publicKey": {
                "id": "https://victim.test/users/alice#main-key",
                "owner": "https://victim.test/users/alice",
                "publicKeyPem": "-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----"
            }
        }))
        .expect("parse actor");

        let err = bind_actor_id("https://evil.test/users/alice", actor.clone())
            .expect_err("an actor whose id is another URL must be rejected");
        assert!(
            matches!(&err, Error::Object(message) if message.contains("https://victim.test/users/alice")),
            "expected an actor id binding error, got: {err:?}"
        );

        let bound = bind_actor_id("https://victim.test/users/alice", actor)
            .expect("the fetched actor URL must resolve");
        assert_eq!(bound.id, "https://victim.test/users/alice");
    }

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let mut pinned = std::pin::pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(val) => val,
            std::task::Poll::Pending => panic!("future unexpectedly pending"),
        }
    }

    #[test]
    fn webfinger_client_returns_handle_error_for_injected_handle() {
        let client = ActivityPub::new();
        let res = block_on(client.webfinger("user@target.example/arbitrary/path?foo=bar#"));
        match res {
            Err(Error::Handle(h)) => {
                assert_eq!(h, "user@target.example/arbitrary/path?foo=bar#");
            }
            other => panic!("expected Error::Handle, got {other:?}"),
        }

        let res_port = block_on(client.webfinger("user@target.example:8443"));
        match res_port {
            Err(Error::Handle(h)) => {
                assert_eq!(h, "user@target.example:8443");
            }
            other => panic!("expected Error::Handle, got {other:?}"),
        }

        let res_local = block_on(client.webfinger("user@localhost"));
        match res_local {
            Err(Error::Handle(h)) => {
                assert_eq!(h, "user@localhost");
            }
            other => panic!("expected Error::Handle, got {other:?}"),
        }
    }

    fn location_headers(location: &[u8]) -> reqwest::header::HeaderMap {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::LOCATION,
            reqwest::header::HeaderValue::from_bytes(location).expect("location header"),
        );
        headers
    }

    #[test]
    fn redirect_target_resolves_relative_and_absolute_locations() {
        let current = Url::parse("https://a.example/@alice").expect("url");
        let relative = redirect_target(
            &current,
            reqwest::StatusCode::FOUND,
            &location_headers(b"/users/alice"),
        )
        .expect("relative Location must parse")
        .expect("a 302 with Location is a redirect");
        assert_eq!(relative.as_str(), "https://a.example/users/alice");

        let absolute = redirect_target(
            &current,
            reqwest::StatusCode::MOVED_PERMANENTLY,
            &location_headers(b"https://b.example/users/alice"),
        )
        .expect("absolute Location must parse")
        .expect("a 301 with Location is a redirect");
        assert_eq!(absolute.as_str(), "https://b.example/users/alice");

        for status in [
            reqwest::StatusCode::SEE_OTHER,
            reqwest::StatusCode::TEMPORARY_REDIRECT,
            reqwest::StatusCode::PERMANENT_REDIRECT,
        ] {
            let next = redirect_target(&current, status, &location_headers(b"/next"))
                .expect("Location must parse");
            assert!(next.is_some(), "{status} must be followed");
        }
    }

    #[test]
    fn redirect_target_ignores_non_redirects_and_missing_locations() {
        let current = Url::parse("https://a.example/@alice").expect("url");
        let ok = redirect_target(
            &current,
            reqwest::StatusCode::OK,
            &location_headers(b"/next"),
        )
        .expect("a 200 is not an error");
        assert!(
            ok.is_none(),
            "a 200 is not a redirect even when it carries Location"
        );

        let missing = redirect_target(
            &current,
            reqwest::StatusCode::FOUND,
            &reqwest::header::HeaderMap::new(),
        )
        .expect("a missing Location is not an error here");
        assert!(
            missing.is_none(),
            "a redirect without Location is reported as a status failure"
        );
    }

    #[test]
    fn redirect_target_rejects_unusable_locations() {
        let current = Url::parse("https://a.example/@alice").expect("url");
        let malformed = redirect_target(
            &current,
            reqwest::StatusCode::FOUND,
            &location_headers(b"http://[not-a-host"),
        )
        .expect_err("a malformed Location must not be followed");
        assert!(
            matches!(malformed, Error::Transport(_)),
            "got {malformed:?}"
        );

        let non_text = redirect_target(
            &current,
            reqwest::StatusCode::FOUND,
            &location_headers(&[0xff]),
        )
        .expect_err("a non-text Location must not be followed");
        assert!(matches!(non_text, Error::Transport(_)), "got {non_text:?}");
    }

    #[test]
    fn validate_redirect_enforces_https_and_forbids_private_destinations() {
        // HTTP downgrade rejection
        let downgrade_target = Url::parse("http://127.0.0.1:8091/healthz").unwrap();
        assert_eq!(
            validate_redirect(&downgrade_target, 0),
            Err("redirect to non-https URL is forbidden")
        );

        let http_remote = Url::parse("http://remote.example/actor").unwrap();
        assert_eq!(
            validate_redirect(&http_remote, 0),
            Err("redirect to non-https URL is forbidden")
        );

        // HTTPS loopback / private IP rejection
        let loopback_target = Url::parse("https://127.0.0.1:8091/healthz").unwrap();
        assert_eq!(
            validate_redirect(&loopback_target, 0),
            Err("redirect to private or local destination is forbidden")
        );

        let https_link_local = Url::parse("https://169.254.169.254/latest/meta-data/").unwrap();
        assert_eq!(
            validate_redirect(&https_link_local, 0),
            Err("redirect to private or local destination is forbidden")
        );

        let https_private = Url::parse("https://10.0.0.1/admin").unwrap();
        assert_eq!(
            validate_redirect(&https_private, 0),
            Err("redirect to private or local destination is forbidden")
        );

        let https_localhost = Url::parse("https://localhost/admin").unwrap();
        assert_eq!(
            validate_redirect(&https_localhost, 0),
            Err("redirect to private or local destination is forbidden")
        );

        let https_v6_loopback = Url::parse("https://[::1]/admin").unwrap();
        assert_eq!(
            validate_redirect(&https_v6_loopback, 0),
            Err("redirect to private or local destination is forbidden")
        );

        // Max hops exceeded
        let https_valid = Url::parse("https://cdn.example.com/actor").unwrap();
        assert_eq!(
            validate_redirect(&https_valid, 10),
            Err("too many redirects")
        );

        // Valid HTTPS redirect
        assert_eq!(validate_redirect(&https_valid, 1), Ok(()));
    }

    #[test]
    fn validate_redirect_rejects_urls_with_credentials() {
        let credentialed = Url::parse("https://alice:hunter2@cdn.example.com/actor").expect("url");
        assert_eq!(
            validate_redirect(&credentialed, 0),
            Err("redirect to URL with credentials is forbidden")
        );
    }

    #[test]
    fn validate_resolved_addrs_rejects_private_and_empty() {
        let loopback: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(validate_resolved_addrs(vec![loopback]).is_err());

        let private: SocketAddr = "10.0.0.1:443".parse().unwrap();
        assert!(validate_resolved_addrs(vec![private]).is_err());

        let link_local: SocketAddr = "169.254.169.254:443".parse().unwrap();
        assert!(validate_resolved_addrs(vec![link_local]).is_err());

        let v6_loopback: SocketAddr = "[::1]:443".parse().unwrap();
        assert!(validate_resolved_addrs(vec![v6_loopback]).is_err());

        // Mixed results (SSRF rebinding/dual-homed attempt)
        let public: SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert!(validate_resolved_addrs(vec![public, loopback]).is_err());

        // Empty addresses
        assert!(validate_resolved_addrs(vec![]).is_err());

        // Pure public addresses
        let v6_public: SocketAddr = "[2606:2800:220:1:248:1893:25c8:1946]:443".parse().unwrap();
        assert!(validate_resolved_addrs(vec![public, v6_public]).is_ok());
    }

    #[test]
    fn dns_resolver_rejects_forbidden_hostnames() {
        use reqwest::dns::Resolve;

        let resolver = SafeDnsResolver;
        assert!(block_on(resolver.resolve("localhost".parse().unwrap())).is_err());
        assert!(block_on(resolver.resolve("127.0.0.1".parse().unwrap())).is_err());
        assert!(block_on(resolver.resolve("10.0.0.1".parse().unwrap())).is_err());
        assert!(block_on(resolver.resolve("169.254.169.254".parse().unwrap())).is_err());
        assert!(block_on(resolver.resolve("[::1]".parse().unwrap())).is_err());
    }

    #[tokio::test]
    async fn dns_resolver_resolves_public_ip_literals() {
        use reqwest::dns::Resolve;

        let resolver = SafeDnsResolver;
        let v4: Vec<SocketAddr> = resolver
            .resolve("93.184.216.34".parse().unwrap())
            .await
            .unwrap()
            .collect();
        assert_eq!(v4, vec!["93.184.216.34:0".parse::<SocketAddr>().unwrap()]);

        let v6: Vec<SocketAddr> = resolver
            .resolve("[2606:2800:220:1:248:1893:25c8:1946]".parse().unwrap())
            .await
            .unwrap()
            .collect();
        assert_eq!(
            v6,
            vec![
                "[2606:2800:220:1:248:1893:25c8:1946]:0"
                    .parse::<SocketAddr>()
                    .unwrap()
            ]
        );
    }

    #[tokio::test]
    async fn resolve_host_checks_ssrf_before_and_after_lookup() {
        fn forbidden_lookup_must_not_run() -> impl Future<Output = std::io::Result<Vec<SocketAddr>>>
        {
            std::future::poll_fn(|_| panic!("lookup must not run for forbidden hosts"))
        }

        assert!(
            resolve_host("localhost", forbidden_lookup_must_not_run())
                .await
                .is_err()
        );
        assert!(
            resolve_host("127.0.0.1", forbidden_lookup_must_not_run())
                .await
                .is_err()
        );
        assert!(
            resolve_host("10.0.0.1", forbidden_lookup_must_not_run())
                .await
                .is_err()
        );
        assert!(
            resolve_host("[::1]", forbidden_lookup_must_not_run())
                .await
                .is_err()
        );

        let public: Vec<SocketAddr> = vec!["93.184.216.34:0".parse().unwrap()];
        let resolved = resolve_host("example.com", async { Ok(public.clone()) }).await;
        assert_eq!(resolved.unwrap(), public);

        let mixed: Vec<SocketAddr> = vec![
            "93.184.216.34:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        ];
        assert!(
            resolve_host("example.com", async { Ok(mixed) })
                .await
                .is_err()
        );

        let empty: std::io::Result<Vec<SocketAddr>> = Ok(Vec::new());
        assert!(resolve_host("example.com", async { empty }).await.is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resolve_host_stalled_lookup_does_not_block_runtime_and_aborts_on_timeout() {
        let progressed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sibling_flag = Arc::clone(&progressed);
        let sibling = tokio::task::spawn(async move {
            tokio::task::yield_now().await;
            sibling_flag.store(true, std::sync::atomic::Ordering::SeqCst);
        });

        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            resolve_host("stalled.example", std::future::pending()),
        )
        .await;

        assert!(
            outcome.is_err(),
            "a stalled DNS lookup must be cancelled by the request timeout"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "timeout should abort promptly"
        );
        assert!(
            progressed.load(std::sync::atomic::Ordering::SeqCst),
            "sibling tasks must keep running while DNS resolution is pending"
        );
        sibling.await.unwrap();
    }

    struct ChunkedBody {
        chunks: std::collections::VecDeque<bytes::Bytes>,
        advertised_size: Option<u64>,
        polls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl http_body::Body for ChunkedBody {
        type Data = bytes::Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            let this = self.get_mut();
            match this.chunks.pop_front() {
                Some(chunk) => {
                    this.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::task::Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
                }
                None => std::task::Poll::Ready(None),
            }
        }

        fn size_hint(&self) -> http_body::SizeHint {
            match self.advertised_size {
                Some(len) => http_body::SizeHint::with_exact(len),
                None => http_body::SizeHint::default(),
            }
        }
    }

    fn build_test_response(
        content_length: Option<usize>,
        chunks: Vec<bytes::Bytes>,
    ) -> (reqwest::Response, Arc<std::sync::atomic::AtomicUsize>) {
        let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let advertised_size = content_length.map(|len| u64::try_from(len).unwrap_or(u64::MAX));
        let body = reqwest::Body::wrap(ChunkedBody {
            chunks: chunks.into(),
            advertised_size,
            polls: Arc::clone(&polls),
        });
        let mut builder = http::Response::builder().status(200);
        if let Some(len) = content_length {
            builder = builder.header(http::header::CONTENT_LENGTH, len.to_string());
        }
        let http_res = builder.body(body).unwrap();
        (reqwest::Response::from(http_res), polls)
    }

    fn make_json_payload(total_len: usize) -> Vec<u8> {
        // Build `{"k":"aaa..."}` of exact length `total_len` (requires total_len >= 9).
        let prefix = b"{\"k\":\"";
        let suffix = b"\"}";
        let pad_len = total_len - prefix.len() - suffix.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(prefix);
        out.resize(prefix.len() + pad_len, b'a');
        out.extend_from_slice(suffix);
        out
    }

    #[test]
    fn read_json_limited_rejects_oversized_content_length() {
        let payload = bytes::Bytes::from(make_json_payload(1025));
        let (response, polls) = build_test_response(Some(payload.len()), vec![payload]);
        let err = block_on(read_json_limited(response, 1024)).unwrap_err();
        assert!(
            matches!(err, Error::Transport(_)),
            "expected Transport error, got {err:?}"
        );
        assert_eq!(
            polls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "body should not be polled when Content-Length exceeds limit"
        );

        let (max_res, max_polls) = build_test_response(Some(MAX_RESPONSE_BYTES + 1), vec![]);
        let max_err = block_on(read_json_limited(max_res, MAX_RESPONSE_BYTES)).unwrap_err();
        assert!(matches!(max_err, Error::Transport(_)));
        assert_eq!(max_polls.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn read_json_limited_rejects_oversized_chunked_body_without_content_length() {
        let payload = make_json_payload(1500);
        let chunks: Vec<bytes::Bytes> = payload
            .chunks(300)
            .map(bytes::Bytes::copy_from_slice)
            .collect();
        assert_eq!(chunks.len(), 5);

        let (response, polls) = build_test_response(None, chunks);
        let err = block_on(read_json_limited(response, 1024)).unwrap_err();
        assert!(
            matches!(err, Error::Transport(_)),
            "expected Transport error, got {err:?}"
        );
        assert_eq!(
            polls.load(std::sync::atomic::Ordering::SeqCst),
            4,
            "streaming should stop as soon as accumulated bytes exceed limit"
        );
    }

    #[test]
    fn read_json_limited_rejects_spoofed_small_content_length() {
        let payload = make_json_payload(1500);
        let chunks: Vec<bytes::Bytes> = payload
            .chunks(300)
            .map(bytes::Bytes::copy_from_slice)
            .collect();
        let (response, polls) = build_test_response(Some(16), chunks);
        let err = block_on(read_json_limited(response, 1024)).unwrap_err();
        assert!(
            matches!(err, Error::Transport(_)),
            "expected Transport error, got {err:?}"
        );
        assert_eq!(polls.load(std::sync::atomic::Ordering::SeqCst), 4);
    }

    #[test]
    fn read_json_limited_accepts_chunked_json_at_exact_limit() {
        let payload = make_json_payload(1024);
        let chunks: Vec<bytes::Bytes> = payload
            .chunks(256)
            .map(bytes::Bytes::copy_from_slice)
            .collect();
        let (response, polls) = build_test_response(None, chunks);
        let value = block_on(read_json_limited(response, 1024)).expect("exact limit should pass");
        assert_eq!(
            value.get("k").and_then(Value::as_str).map(str::len),
            Some(1024 - 8)
        );
        assert_eq!(polls.load(std::sync::atomic::Ordering::SeqCst), 4);
    }

    #[test]
    fn read_json_limited_rejects_invalid_json_within_limit() {
        let (response, _polls) =
            build_test_response(Some(14), vec![bytes::Bytes::from_static(b"not valid json")]);
        let err = block_on(read_json_limited(response, 1024)).unwrap_err();
        assert!(matches!(err, Error::Transport(_)));
    }

    #[test]
    fn mastodon_inline_replies_first_page_keeps_items_and_next() {
        let note_value: Value =
            serde_json::from_str(include_str!("../tests/fixtures/mastodon_note.json"))
                .expect("note fixture is JSON");
        let note = Note::from_json(&note_value).expect("parse Mastodon note");
        assert_eq!(
            note.replies.as_deref(),
            Some("https://mastodon.example/users/alice/statuses/1/replies")
        );

        let page = inline_page(note_value.get("replies").expect("fixture has replies"))
            .expect("inline page parses")
            .expect("Mastodon inline first page must be recognized");
        assert_eq!(
            page.items
                .iter()
                .map(|item| item["id"].as_str().expect("reply id"))
                .collect::<Vec<_>>(),
            [
                "https://mastodon.example/users/bob/statuses/2",
                "https://mastodon.example/users/carol/statuses/3",
            ]
        );
        assert_eq!(
            page.next.as_deref(),
            Some("https://mastodon.example/users/alice/statuses/1/replies?page=true")
        );
    }

    #[test]
    fn inline_first_page_wins_over_its_id_and_reads_single_member_objects() {
        let value = serde_json::json!({
            "id": "https://mastodon.example/users/alice/statuses/1/replies",
            "type": "Collection",
            "totalItems": 1,
            "first": {
                "id": "https://mastodon.example/users/alice/statuses/1/replies?page=true",
                "type": "OrderedCollectionPage",
                "next": "https://mastodon.example/users/alice/statuses/1/replies?page=2",
                "orderedItems": {
                    "id": "https://mastodon.example/users/bob/statuses/2",
                    "type": "Note"
                }
            }
        });
        let page = inline_page(&value)
            .expect("inline page parses")
            .expect("inline first must not be treated as a link");
        assert_eq!(page.items.len(), 1);
        assert_eq!(
            page.items[0]["id"],
            "https://mastodon.example/users/bob/statuses/2"
        );
        assert_eq!(
            page.next.as_deref(),
            Some("https://mastodon.example/users/alice/statuses/1/replies?page=2")
        );
    }

    #[test]
    fn linked_first_page_is_left_for_the_client_to_fetch() {
        let value = serde_json::json!({
            "id": "https://mastodon.example/users/alice/statuses/1/replies",
            "type": "Collection",
            "first": "https://mastodon.example/users/alice/statuses/1/replies?page=true"
        });
        assert!(
            inline_page(&value)
                .expect("a linked collection is not an inline page error")
                .is_none(),
            "a first URL must be fetched by first_page, not read inline"
        );
    }

    #[test]
    fn top_level_collection_page_is_read_inline() {
        let value = serde_json::json!({
            "id": "https://mastodon.example/users/alice/outbox",
            "type": "OrderedCollectionPage",
            "orderedItems": [{"id": "https://mastodon.example/users/alice/statuses/1"}],
            "next": "https://mastodon.example/users/alice/outbox?page=2"
        });
        let page = inline_page(&value)
            .expect("top-level page parses")
            .expect("a page response is already the first page");
        assert_eq!(page.items.len(), 1);
        assert_eq!(
            page.next.as_deref(),
            Some("https://mastodon.example/users/alice/outbox?page=2")
        );
    }
}
