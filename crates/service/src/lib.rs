//! Shared-secret authentication for internal service calls.
//!
//! Every gRPC service validates the secret on every RPC. In-process adapters do
//! not carry a secret; the moment a call crosses a process boundary it must use
//! [`SharedSecret::verify`] in the server interceptor and [`SharedSecret::attach`]
//! on the client.

use std::fmt;

use thiserror::Error;

/// Metadata key carrying the shared secret on internal gRPC calls.
pub const SHARED_SECRET_HEADER: &str = "x-nodus-service-secret";

/// A service-to-service shared secret.
#[derive(Clone)]
pub struct SharedSecret(String);

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SharedSecret {}

impl SharedSecret {
    /// Build from a configured value. Empty secrets and values that are not
    /// visible ASCII are rejected so a missing environment variable, a trailing
    /// newline from a mounted secret file, or a non-ASCII character cannot
    /// silently disable authentication or fail on the first RPC.
    pub fn new(value: impl Into<String>) -> Result<Self, Error> {
        let value = value.into();
        if value.is_empty() {
            return Err(Error::Empty);
        }
        if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(Error::InvalidCharacters);
        }
        Ok(Self(value))
    }

    /// Read a secret from the environment.
    pub fn from_env(name: &str) -> Result<Self, Error> {
        let value = std::env::var(name).map_err(|_| Error::Missing(name.to_owned()))?;
        Self::new(value)
    }

    /// The metadata value to attach to an outgoing call.
    #[must_use]
    pub fn attach(&self) -> &str {
        &self.0
    }

    /// Validate the value presented by a peer in constant time.
    pub fn verify(&self, presented: Option<&str>) -> Result<(), Error> {
        let Some(presented) = presented else {
            return Err(Error::Unauthenticated);
        };
        if constant_time_eq(self.0.as_bytes(), presented.as_bytes()) {
            Ok(())
        } else {
            Err(Error::Unauthenticated)
        }
    }
}

/// Compare byte strings without short-circuiting on the first mismatch.
fn constant_time_eq(expected: &[u8], actual: &[u8]) -> bool {
    let mut diff = u8::from(expected.len() != actual.len());
    for (index, &left) in expected.iter().enumerate() {
        let right = actual.get(index).copied().unwrap_or(0);
        diff = std::hint::black_box(diff | (left ^ right));
    }
    std::hint::black_box(diff) == 0
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SharedSecret(<redacted>)")
    }
}

/// gRPC transport integration.
///
/// The interceptor attaches the secret on the client and verifies it on the
/// server. The secret never appears in a status message or log line.
#[cfg(feature = "grpc")]
pub mod grpc {
    use tonic::metadata::{Ascii, MetadataValue};
    use tonic::service::Interceptor;
    use tonic::{Request, Status};

    use super::{Error, SHARED_SECRET_HEADER, SharedSecret};

    /// Client interceptor that attaches the configured secret to every call.
    #[derive(Clone)]
    pub struct ClientSecret {
        value: MetadataValue<Ascii>,
    }

    impl std::fmt::Debug for ClientSecret {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("ClientSecret(<redacted>)")
        }
    }

    impl ClientSecret {
        /// Build a client interceptor, parsing the secret as metadata up front
        /// so an unusable secret fails at startup rather than on the first RPC.
        ///
        /// # Errors
        /// [`Error::InvalidCharacters`] when the secret is not valid ASCII metadata.
        pub fn new(secret: SharedSecret) -> Result<Self, Error> {
            let SharedSecret(raw) = secret;
            let value = MetadataValue::<Ascii>::try_from(raw.as_str())
                .map_err(|_| Error::InvalidCharacters)?;
            Ok(Self { value })
        }
    }

    impl Interceptor for ClientSecret {
        fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
            request
                .metadata_mut()
                .insert(SHARED_SECRET_HEADER, self.value.clone());
            Ok(request)
        }
    }

    /// Server-side check for one request. Duplicate headers are rejected rather
    /// than treating one of several values as authoritative.
    #[expect(
        clippy::result_large_err,
        reason = "tonic interceptors and handlers expect Status directly"
    )]
    pub fn verify<T>(secret: &SharedSecret, request: &Request<T>) -> Result<(), Status> {
        let values = request.metadata().get_all(SHARED_SECRET_HEADER);
        let mut values = values.iter();
        let presented = match values.next() {
            Some(value) if values.next().is_none() => value.to_str().ok(),
            _ => None,
        };
        secret
            .verify(presented)
            .map_err(|_| Status::unauthenticated("service is not authenticated"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn the_client_attaches_the_secret_and_the_server_verifies_it() {
            let secret = SharedSecret::new("s3cret").expect("secret");
            let mut interceptor = ClientSecret::new(secret.clone()).expect("client secret");
            let request = interceptor.call(Request::new(())).expect("call");
            assert!(verify(&secret, &request).is_ok());
        }

        #[test]
        fn a_request_without_the_secret_is_rejected() {
            let secret = SharedSecret::new("s3cret").expect("secret");
            assert!(verify(&secret, &Request::new(())).is_err());
        }

        #[test]
        fn a_request_with_an_empty_secret_is_rejected() {
            let secret = SharedSecret::new("s3cret").expect("secret");
            let mut request = Request::new(());
            request
                .metadata_mut()
                .insert(SHARED_SECRET_HEADER, "".parse().unwrap());
            assert!(verify(&secret, &request).is_err());
        }

        #[test]
        fn a_request_with_a_wrong_secret_is_rejected() {
            let secret = SharedSecret::new("s3cret").expect("secret");
            let mut request = Request::new(());
            request
                .metadata_mut()
                .insert(SHARED_SECRET_HEADER, "wrong".parse().unwrap());
            assert!(verify(&secret, &request).is_err());
        }

        #[test]
        fn duplicate_secret_headers_are_rejected() {
            let secret = SharedSecret::new("s3cret").expect("secret");
            for presented in [["s3cret", "s3cret"], ["wrong", "s3cret"]] {
                let mut request = Request::new(());
                for value in presented {
                    request
                        .metadata_mut()
                        .append(SHARED_SECRET_HEADER, value.parse().expect("metadata value"));
                }
                assert!(verify(&secret, &request).is_err());
            }
        }
    }
}

/// Why service authentication failed.
#[derive(Debug, Error)]
pub enum Error {
    /// No secret was configured.
    #[error("service secret is empty")]
    Empty,
    /// The configured secret contains whitespace, control or non-ASCII characters.
    #[error("service secret must contain only visible ASCII characters")]
    InvalidCharacters,
    /// The configured environment variable is absent.
    #[error("service secret {0} is not set")]
    Missing(String),
    /// The peer did not present the expected secret.
    #[error("service is not authenticated")]
    Unauthenticated,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_matching_secret_is_accepted() {
        let secret = SharedSecret::new("s3cret").expect("secret");
        assert!(secret.verify(Some("s3cret")).is_ok());
    }

    #[test]
    fn a_missing_or_wrong_secret_is_rejected() {
        let secret = SharedSecret::new("s3cret").expect("secret");
        assert!(matches!(secret.verify(None), Err(Error::Unauthenticated)));
        assert!(matches!(
            secret.verify(Some("")),
            Err(Error::Unauthenticated)
        ));
        assert!(matches!(
            secret.verify(Some("s")),
            Err(Error::Unauthenticated)
        ));
        assert!(matches!(
            secret.verify(Some("s3cr")),
            Err(Error::Unauthenticated)
        ));
        assert!(matches!(
            secret.verify(Some("other")),
            Err(Error::Unauthenticated)
        ));
        assert!(matches!(
            secret.verify(Some("s3cret ")),
            Err(Error::Unauthenticated)
        ));
        assert!(matches!(
            secret.verify(Some("s3cret_more")),
            Err(Error::Unauthenticated)
        ));
        assert!(matches!(
            secret.verify(Some("a3cret")),
            Err(Error::Unauthenticated)
        ));
        assert!(matches!(
            secret.verify(Some("s3xret")),
            Err(Error::Unauthenticated)
        ));
        assert!(matches!(
            secret.verify(Some("s3crex")),
            Err(Error::Unauthenticated)
        ));
    }

    #[test]
    fn an_empty_secret_is_rejected() {
        assert!(matches!(SharedSecret::new(""), Err(Error::Empty)));
    }

    #[test]
    fn whitespace_control_and_non_ascii_secrets_are_rejected() {
        for value in [
            " ",
            "   ",
            "s3cret\n",
            " s3cret",
            "s3cret ",
            "s3\tcret",
            "s3\u{7f}cret",
            "s\u{e9}cret",
        ] {
            assert!(
                matches!(SharedSecret::new(value), Err(Error::InvalidCharacters)),
                "expected {value:?} to be rejected"
            );
        }
    }

    #[test]
    fn equality_uses_constant_time_comparison() {
        let secret = SharedSecret::new("s3cret").expect("secret");
        assert_eq!(secret, secret.clone());
        assert_ne!(secret, SharedSecret::new("other").expect("secret"));
        assert_ne!(secret, SharedSecret::new("s3cret_more").expect("secret"));
    }

    #[test]
    fn from_env_rejects_missing_variable() {
        let missing_var = "NODUS_TEST_MISSING_SECRET_XYZ_987";
        assert!(matches!(
            SharedSecret::from_env(missing_var),
            Err(Error::Missing(ref name)) if name == missing_var
        ));
    }

    #[test]
    fn from_env_reads_existing_variable() {
        if std::env::var("PATH").is_ok() {
            let secret = SharedSecret::from_env("PATH").expect("secret from PATH");
            assert!(secret.verify(std::env::var("PATH").ok().as_deref()).is_ok());
        }
    }

    #[test]
    fn verification_across_length_variations() {
        let expected_str = "a_sufficiently_long_service_token_12345";
        let secret = SharedSecret::new(expected_str).expect("secret");

        // Lengths from 0 to 60 with prefix slices or extended strings
        for len in 0..=60 {
            let candidate: String = if len <= expected_str.len() {
                expected_str[..len].to_string()
            } else {
                let mut s = expected_str.to_string();
                s.extend(std::iter::repeat_n('x', len - expected_str.len()));
                s
            };

            if len == expected_str.len() {
                assert!(secret.verify(Some(&candidate)).is_ok());
            } else {
                assert!(matches!(
                    secret.verify(Some(&candidate)),
                    Err(Error::Unauthenticated)
                ));
            }
        }
    }
}
