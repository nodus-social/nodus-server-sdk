//! A signed GET must be re-signed on every redirect hop.
//!
//! A mock HTTPS server records the request head it receives for each hop, so a test can check that
//! the `Signature` on the redirect target covers that target's own `Host` and `(request-target)`
//! instead of the first hop's.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use nodus_activitypub_client::core::Error;
use nodus_activitypub_client::{ActivityPub, HttpSigner};
use nodus_federation::signature::crypto::RsaVerifier;
use nodus_federation::{HttpSignature, Verifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const KEY_ID: &str = "https://a.example/actor#main-key";

const ACTOR_JSON: &str =
    r#"{"id":"https://a.example/users/alice","type":"Person","preferredUsername":"alice"}"#;

const REMOTE_ACTOR_JSON: &str =
    r#"{"id":"https://b.example/users/alice","type":"Person","preferredUsername":"alice"}"#;

const RENAMED_ACTOR_JSON: &str =
    r#"{"id":"https://a.example/users/bob","type":"Person","preferredUsername":"bob"}"#;

const WEBFINGER_JRD: &str = r#"{"subject":"acct:alice@a.example","links":[{"rel":"self","type":"application/activity+json","href":"https://a.example/@alice"}]}"#;

const PRIVATE_KEY: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDEp4TevhjMMyzN
lJfnfJ/2i1urKcLQigHZwmil8Ir93+euhYPnSJm8h1A35WKm6Pjs41upddgtXzwS
1MNyI1V7ClZQhL8hqSDkF9FVIfB+M8wZTDJRDPOPfapyNNCJh+d0HTZJ1SlT+cnl
AmdipqM3vEBNCTmRDE4mMHpLJoJsy0qe/iIUhziMviR9DTwYMwcRIwDSv1sT5hsp
pdN32SEdRFkPyvNzzPf7IOwRTV2WPEwaynk/uPlV4I+MVAYLv8VGc4Vs7+zb8IKe
d/uiuqOrccrxpQStPRg8VO/AMs+OkxQjZIXofzHLaEk3Rp9UyiVer1NqFDvye/7h
mVp068O5AgMBAAECggEAXkAzjFXrqKK2TGl1THsMZ6tu6eAAANbEAEwOv8lDtF2F
ur0+9LB1DkiEB+Ymm/x4oYBuRA+45jYIorXaXm/U3j2cFMcqm8VlgCxyJa04iCPn
JBDC5NmiOhlugYISmHfMVHhTtps1TYwgWWQHjN50x5ev8bwEHSKaqe7+DdqNE/qb
WbhKO1BlyD29LP/HIMZRJG57XyNN0HpxVhPswmpPttS04xH0g3q+NdEGuKItTAWV
SzvoohO9YvfFKb4bV5dygluiuoa9/cALnMF7rxzyKHlquzyhkprC7sjjmJbzMqNn
lBSZDGcCCSlRyNouPca9Se9mwP6obxTiG3+SKurUqQKBgQDwVyBtCW8B7zztXZ0o
pTUo15oOwQpwOM3OE4GPisPhbnD5vHz5M1AiJT6cd6XcZcrXjPOroURSuFc2RESA
8/VZ88upLxds5rSz5dt1FlUdYgaihkVpsjmHFC6gbQnzTCq6eCoARiKhclrqHumc
ykDaOv22vUq98ke8QnQRo/nKpwKBgQDRd7YINkDXdrrLKIaWAxOhRVscLTNBUNC6
GaspayzeADHNv0GXr+hr4J2ylHJ2l55R6KO8FGdBlC/XZxpRfOWCiVOYDhsRKL43
j0fXNwaH6+wRrMKXjB5ebulobpKajia9I5L1pLVZbhGibmoGb/Vbf+qoha/W/NG2
ujDcTKyqnwKBgQCpTVbEOH8AJ90NgIJy3V4DNU2K0yVdREaFwmvkB+ZQaRIgeky2
5xSt2PqwEgC+rt4i1WHZJzMP6ldVHOX8yN2uzfRLa6beye3FREhBxMeUeTcfSeKf
wDKSGv91dxopTyBSVs+PfdhrTjkI71m1XywsDp4nGlUKVR9/WHiW7KHLxQKBgCSx
/RC5OGjGovieM92p0lGJTenEvVru5nIDtyl9XhHSJOdvXvVM2sGzSs0TFm5SJ2kg
ATcct+4UIMFyjXjDEY3pstxLdFBwO8qN7j70o89B9EwwYLKd2GAgvAEQhdxPlNfD
mKYx4Zc2Ih67ixVvnaMW6Kv3J5PZHIAPZCnjwMfvAoGAZGIftiL1MvK+nmZ8VTIh
9I3PBNuN1v/I8aIWa59RTKKhk1wwgHrJ9auz/ajR+zLDAVy8C8CYImNcXjwA6mY3
5343n77/SxYmSHkWYQBch0huGT8CqMOWDV2A7QgalrvOlkWTC3lZ0Fy+617+3mbx
lX3trh0JSi5yfhJrGkDGTMM=
-----END PRIVATE KEY-----
";

const PUBLIC_KEY: &str = "\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxKeE3r4YzDMszZSX53yf
9otbqynC0IoB2cJopfCK/d/nroWD50iZvIdQN+Vipuj47ONbqXXYLV88EtTDciNV
ewpWUIS/Iakg5BfRVSHwfjPMGUwyUQzzj32qcjTQiYfndB02SdUpU/nJ5QJnYqaj
N7xATQk5kQxOJjB6SyaCbMtKnv4iFIc4jL4kfQ08GDMHESMA0r9bE+YbKaXTd9kh
HURZD8rzc8z3+yDsEU1dljxMGsp5P7j5VeCPjFQGC7/FRnOFbO/s2/CCnnf7orqj
q3HK8aUErT0YPFTvwDLPjpMUI2SF6H8xy2hJN0afVMolXq9TahQ78nv+4ZladOvD
uQIDAQAB
-----END PUBLIC KEY-----
";

const TLS_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUUQuTKcS2hByetE67XHuKEvjvubowDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJYS5leGFtcGxlMB4XDTI2MTIyMjIyMjgxM1oXDTM2MTIx
OTIyMjgxM1owFDESMBAGA1UEAwwJYS5leGFtcGxlMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAw668kpuZxotH+nwgSCElTVctrdQrf4MfGF1Kp3sqoQeV
9URv/zH9tAjNPRc+rDTuTItz8LyrSEMeO0K+KO1zbHoKUE+xH+Qjevid+lgrDvm5
SvjHbabWion5u11Uyg7stBdtR0+J74l7rzHcObG4FhImWUPP+RUtBnbeFRL0ffow
QK1W7BmrL51Ct1YClqsLiwwsr+dB25cQsBtkC4VM6QPlVhqbjJiYpFC7sMhA6xZ0
PHdDTdgHBx6eORpZPys1F5NZJXqnAFeaGchu09/DxWdOBY3rqWA+B5VJMj4yEH3g
JSMP+KpWDIQY/D/qd8A8s/8QkkTbstn9zeR8AmdjgwIDAQABo1MwUTAdBgNVHQ4E
FgQUjUHOa5wzpmRlytBHWQ0WVSgBjbgwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHREE
GDAWgglhLmV4YW1wbGWCCWIuZXhhbXBsZTANBgkqhkiG9w0BAQsFAAOCAQEANy6E
ExHou4LcOP0+WQi6faoytPmRsiwb+tePUDgSCaqoT6eGQFF8eWTVYolIwBzBFb9g
jZaBhCzhI2dxIKev6bbppFjcHdCNSeKecoUBZgDqST+B2KRtaiUa3KEKcqzDZhND
s8wIW+fD/SE7SSivdPbW3UGpkf+dNDRmZny0kadiWL6CjTg3JDfjHUvuXbUzvuP1
a271rWj13XiMWfWvEAp21oUNZimd+N9Ef8J3jYdh3vbfRv/UjxDzSQEQYPuy7jKb
0WtaQwJPCF/bLWIvOXC7a2DD6QhTDKAbID2RFUiVFPVSYhmimmZUPtT8DHqIp2O3
ppmszOYqH0c4WDczmw==
-----END CERTIFICATE-----
";

const TLS_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDDrrySm5nGi0f6
fCBIISVNVy2t1Ct/gx8YXUqneyqhB5X1RG//Mf20CM09Fz6sNO5Mi3PwvKtIQx47
Qr4o7XNsegpQT7Ef5CN6+J36WCsO+blK+MdtptaKifm7XVTKDuy0F21HT4nviXuv
Mdw5sbgWEiZZQ8/5FS0Gdt4VEvR9+jBArVbsGasvnUK3VgKWqwuLDCyv50HblxCw
G2QLhUzpA+VWGpuMmJikULuwyEDrFnQ8d0NN2AcHHp45Glk/KzUXk1kleqcAV5oZ
yG7T38PFZ04FjeupYD4HlUkyPjIQfeAlIw/4qlYMhBj8P+p3wDyz/xCSRNuy2f3N
5HwCZ2ODAgMBAAECggEAFe0s/SKJWxl9QcCJ33szUlS77hfxndKj99dwR48CClQu
xfJauFYyLuuzj65cm/A8aYBQx/9kE+9NYmeKpkxhHB0arcAYQVIPdbaJASXDAWUT
EacJtaw1qwVl4cxF9XQxqsZbPNvZQWl+3fUwz5gt3+89s8/o7GimiGxmWycqFTly
6O4B4aXJFrjXEeByitjkgKTa28pn49U+hueKHJDa0lopYvaLH4VjIHz+XD8j04O0
OBF1U/pViGX+/HbRT5j88l1LJTNxkb6iQ59uHDf+lZ5VdubMpNFAg/9kc4KIUkGf
njgj+t4vnlVHxZXmIdMrhREGkNqXE7UQD6kf1HtvSQKBgQDgghjHO55uryuiymWH
iKx4MmyxUFGx89ZjMzerP5FiGXJ30Q2UdIa1v9u9CniURfJfDIUV7p7k3IBfPvKn
qDq2jq4P/dmSePbiZbNC3AmILTLIxYzMsUWAQLuiXDShFuIf+xBsR/x2tA8Ep4v8
tjjoNALD9K5CA7EAuJPsUG8uGQKBgQDfIYkUzL9l9+WPuaQjcHX/EI2mixlCgY27
ywKboco10u7Gz6w72oFiHwBfklYEOjRaxv3TCFO7Wp7TQkECrb7Q7uy6auhKkujd
sVbgTDI8uT0TcFjYtAZn5++vfCZDObghtdISAbmEM4+NcRvBAR8ehvk6F15xKmfM
X/9WCCLZ+wKBgQCzWrt4zsQvIHn3v0GFGUbPb1kt/kCFrYrkDRK4GDyI5lNwLO5w
XvcPU4q0Zx0VNxv9mv7nGo6Nvyo+7QblsZvWI/4igGXEgiaZjy26iBaFV7ZudoOZ
MzWW1CASAR96YdGcQvJHzup92jL1QPSwmtKzjnl3Go3r5w8MyGhELa3kYQKBgAHb
BInQvhK6AgW09IF68PBDEfp9k6My8pvKL2Zd7RGPhH7QwUzqH0NSoK0qyV5VoZPT
rc6wdgnL0iBNn77G9RxFsGBIfVAJcrhNPjy1RYGtxK1BtOtwa9E3Y43hCWxrsXVO
TsXpj8Jir2Hsu99aBAk79Bygjx9/y8cuUTBE9w07AoGAeT1Gsm+N2KBQuXLDWmL7
OShlJ/y7o1hSS1qgD/V9bwlkZTKbCtNEdpKuCA6WrjxLr+PRxY0VHNoL1BmyA7Hn
qgG2w9lcSPudAvtBfJ8wDns8npYxo7IJaSzJeiyrCngxhXZDcmjieQ2G3kF+8ayK
LL1OXHT6bnoz+FVclUOOSqo=
-----END PRIVATE KEY-----
";

/// One request head the mock server received.
#[derive(Clone, Debug)]
struct Recorded {
    /// Request target (path and query) as it appeared on the request line.
    target: String,
    /// Request headers with lowercased names.
    headers: Vec<(String, String)>,
}

impl Recorded {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    fn header_count(&self, name: &str) -> usize {
        self.headers.iter().filter(|(key, _)| key == name).count()
    }
}

/// How the mock server answers one request target.
#[derive(Clone, Debug)]
enum Reply {
    /// `302 Found` naming this `Location`.
    Redirect(String),
    /// `200 OK` carrying this JSON body.
    Json(&'static str),
}

/// A mock HTTPS server that answers by request target and records every request head.
struct MockServer {
    addr: SocketAddr,
    recorded: Arc<Mutex<Vec<Recorded>>>,
}

impl MockServer {
    async fn start(routes: Vec<(&'static str, Reply)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock address");
        let acceptor = TlsAcceptor::from(Arc::new(server_config()));
        let routes = Arc::new(routes);
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&recorded);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let routes = Arc::clone(&routes);
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    let _ = serve(acceptor, stream, &routes, &sink).await;
                });
            }
        });
        Self { addr, recorded }
    }

    fn take(&self) -> Vec<Recorded> {
        std::mem::take(&mut *self.recorded.lock().expect("recorded lock"))
    }
}

async fn serve(
    acceptor: TlsAcceptor,
    stream: tokio::net::TcpStream,
    routes: &[(&'static str, Reply)],
    sink: &Mutex<Vec<Recorded>>,
) -> std::io::Result<()> {
    let mut tls = acceptor.accept(stream).await?;
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = tls.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buf[..read]);
    }
    let Some(request) = parse_head(&head) else {
        return Ok(());
    };
    let response = match routes.iter().find(|(path, _)| *path == request.target) {
        Some((_, Reply::Redirect(location))) => format!(
            "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        ),
        Some((_, Reply::Json(body))) => format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/activity+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
            body.len()
        ),
        None => {
            "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned()
        }
    };
    sink.lock().expect("recorded lock").push(request);
    tls.write_all(response.as_bytes()).await?;
    tls.flush().await?;
    tls.shutdown().await
}

fn parse_head(head: &[u8]) -> Option<Recorded> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let target = lines.next()?.split(' ').nth(1)?.to_owned();
    let headers = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Some(Recorded { target, headers })
}

fn server_config() -> rustls::ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("supported protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(der_from_pem(TLS_CERT_PEM))],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der_from_pem(TLS_KEY_PEM))),
        )
        .expect("mock server certificate");
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

fn der_from_pem(pem: &str) -> Vec<u8> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("PEM body is base64")
}

/// A signer-configured client that reaches `addresses` and accepts the mock certificate.
fn signed_client(addresses: &[(&str, SocketAddr)]) -> ActivityPub {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .tls_danger_accept_invalid_certs(true);
    for (domain, addr) in addresses {
        builder = builder.resolve(domain, *addr);
    }
    let signer = HttpSigner::from_pkcs8_pem(KEY_ID, PRIVATE_KEY).expect("signer");
    ActivityPub::from_client(builder.build().expect("test client")).with_signer(signer)
}

/// Assert the request carried one `Host` and a `Signature` that verifies over its own target/host.
fn verify_request_signature(request: &Recorded) {
    assert_eq!(
        request.header_count("host"),
        1,
        "exactly one Host header must reach {}",
        request.target
    );
    let signature = HttpSignature::parse(request.header("signature").expect("signature header"))
        .expect("signature parses");
    assert_eq!(signature.key_id, KEY_ID);
    assert_eq!(
        signature.headers,
        ["(request-target)", "host", "date"],
        "a signed GET covers (request-target), host, and date only"
    );
    let message = signature
        .signing_string(|name| match name {
            "(request-target)" => Some(format!("get {}", request.target)),
            "host" => request.header("host").map(str::to_owned),
            "date" => request.header("date").map(str::to_owned),
            other => panic!("unexpected signed header {other}"),
        })
        .expect("signing string");
    RsaVerifier::from_public_key_pem(PUBLIC_KEY)
        .expect("verifier")
        .verify(
            KEY_ID,
            "rsa-sha256",
            message.as_bytes(),
            &signature.signature,
        )
        .expect("signature must cover this hop's (request-target) and host");
}

#[tokio::test]
async fn signed_get_resigns_the_request_target_across_a_same_host_redirect() {
    let server = MockServer::start(vec![
        ("/@alice", Reply::Redirect("/users/alice".to_owned())),
        ("/users/alice", Reply::Json(ACTOR_JSON)),
    ])
    .await;
    let client = signed_client(&[("a.example", server.addr)]);

    let actor = client
        .actor_url("https://a.example/@alice")
        .await
        .expect("actor behind a same-host redirect");

    assert_eq!(actor.id, "https://a.example/users/alice");
    let hops = server.take();
    assert_eq!(hops.len(), 2, "the redirect must cost a second request");
    assert_eq!(hops[0].target, "/@alice");
    assert_eq!(hops[0].header("host"), Some("a.example"));
    assert_eq!(hops[1].target, "/users/alice");
    assert_eq!(hops[1].header("host"), Some("a.example"));
    verify_request_signature(&hops[0]);
    verify_request_signature(&hops[1]);
}

#[tokio::test]
async fn signed_get_resigns_host_and_target_across_a_cross_host_redirect() {
    let origin = MockServer::start(vec![(
        "/@alice",
        Reply::Redirect("https://b.example/users/alice".to_owned()),
    )])
    .await;
    let target = MockServer::start(vec![("/users/alice", Reply::Json(REMOTE_ACTOR_JSON))]).await;
    let client = signed_client(&[("a.example", origin.addr), ("b.example", target.addr)]);

    let actor = client
        .actor_url("https://a.example/@alice")
        .await
        .expect("actor behind a cross-host redirect");

    assert_eq!(actor.id, "https://b.example/users/alice");
    let first = origin.take();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].header("host"), Some("a.example"));
    verify_request_signature(&first[0]);

    let second = target.take();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].target, "/users/alice");
    assert_eq!(
        second[0].header("host"),
        Some("b.example"),
        "the new host must not inherit the origin's Host header"
    );
    verify_request_signature(&second[0]);
}

#[tokio::test]
async fn signed_get_refuses_redirects_that_break_the_ssrf_policy() {
    let server = MockServer::start(vec![
        (
            "/private",
            Reply::Redirect("https://127.0.0.1/users/alice".to_owned()),
        ),
        (
            "/downgrade",
            Reply::Redirect("http://a.example/users/alice".to_owned()),
        ),
    ])
    .await;
    let client = signed_client(&[("a.example", server.addr)]);

    let private = client
        .actor_url("https://a.example/private")
        .await
        .expect_err("a redirect to a loopback destination must be refused");
    assert!(
        matches!(&private, Error::Transport(message) if message.contains("private or local")),
        "got {private:?}"
    );

    let downgrade = client
        .actor_url("https://a.example/downgrade")
        .await
        .expect_err("a redirect to plain HTTP must be refused");
    assert!(
        matches!(&downgrade, Error::Transport(message) if message.contains("non-https")),
        "got {downgrade:?}"
    );

    let hops = server.take();
    assert_eq!(
        hops.len(),
        2,
        "each refused redirect stops after its own hop"
    );
}

#[tokio::test]
async fn signed_get_stops_after_ten_redirects() {
    let server = MockServer::start(vec![("/loop", Reply::Redirect("/loop".to_owned()))]).await;
    let client = signed_client(&[("a.example", server.addr)]);

    let error = client
        .actor_url("https://a.example/loop")
        .await
        .expect_err("a redirect loop must be refused");

    assert!(
        matches!(&error, Error::Transport(message) if message.contains("too many redirects")),
        "got {error:?}"
    );
    assert_eq!(
        server.take().len(),
        11,
        "the first request plus ten followed redirects"
    );
}

#[tokio::test]
async fn actor_url_rejects_a_redirect_whose_document_names_another_actor() {
    let server = MockServer::start(vec![
        ("/@alice", Reply::Redirect("/users/alice".to_owned())),
        ("/users/alice", Reply::Json(RENAMED_ACTOR_JSON)),
    ])
    .await;
    let client = signed_client(&[("a.example", server.addr)]);

    let error = client
        .actor_url("https://a.example/@alice")
        .await
        .expect_err("a redirect to another actor's document must be refused");

    assert!(
        matches!(&error, Error::Object(message)
            if message.contains("does not match fetched URL")
                && message.contains("https://a.example/users/bob")),
        "got {error:?}"
    );
}

#[tokio::test]
async fn actor_rejects_a_cross_origin_identity_migration() {
    let origin = MockServer::start(vec![
        (
            "/.well-known/webfinger?resource=acct%3Aalice%40a.example",
            Reply::Json(WEBFINGER_JRD),
        ),
        (
            "/@alice",
            Reply::Redirect("https://b.example/users/alice".to_owned()),
        ),
    ])
    .await;
    let target = MockServer::start(vec![("/users/alice", Reply::Json(REMOTE_ACTOR_JSON))]).await;
    let client = signed_client(&[("a.example", origin.addr), ("b.example", target.addr)]);

    let error = client
        .actor("alice@a.example")
        .await
        .expect_err("a handle must not resolve to another origin's actor");

    assert!(
        matches!(&error, Error::Object(message)
            if message.contains("not on the WebFinger origin")),
        "got {error:?}"
    );
}
