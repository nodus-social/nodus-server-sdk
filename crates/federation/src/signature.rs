//! The HTTP `Signature` envelope.
//!
//! Signing and verification are ports: an instance chooses its key custody and crypto
//! provider. The crate owns the header grammar and the canonical signing string.

use std::collections::HashSet;
use std::fmt;

/// Why a signature header or signing string was invalid.
#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    /// A required parameter is missing.
    #[error("signature is missing {0}")]
    Missing(&'static str),
    /// The header is not `key="value"` pairs.
    #[error("malformed signature header")]
    Malformed,
    /// The algorithm is not supported by the caller.
    #[error("unsupported signature algorithm: {0}")]
    Algorithm(String),
    /// The signing string has no headers.
    #[error("signature has no headers")]
    Empty,
    /// Key material or a cryptographic operation failed.
    #[error("signature crypto failed: {0}")]
    Crypto(String),
}

/// A parsed `Signature` / `Authorization: Signature` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpSignature {
    /// Key id, normally an actor's `#main-key`.
    pub key_id: String,
    /// `rsa-sha256`, `hs2019`, `ed25519`, etc.
    pub algorithm: String,
    /// Header names in signing order.
    pub headers: Vec<String>,
    /// Base64 signature.
    pub signature: String,
    /// Optional `created` parameter (Unix timestamp in seconds).
    pub created: Option<i64>,
    /// Optional `expires` parameter (Unix timestamp in seconds).
    pub expires: Option<i64>,
}

impl HttpSignature {
    /// Parse the parameters of an HTTP signature header.
    ///
    /// # Errors
    /// [`SignatureError::Malformed`] when the header is not a sequence of
    /// `name="value"` quoted parameters (or integer `created`/`expires`
    /// parameters), contains duplicate parameter names, or contains control
    /// characters; [`SignatureError::Empty`] when `headers` is empty.
    pub fn parse(header: &str) -> Result<Self, SignatureError> {
        if header
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(SignatureError::Malformed);
        }
        let header = strip_signature_scheme(header);
        if header.is_empty() {
            return Err(SignatureError::Malformed);
        }
        let mut parser = ParameterParser::new(header);
        let mut seen = HashSet::new();
        let mut key_id = None;
        let mut algorithm = None;
        let mut headers = None;
        let mut signature = None;
        let mut created = None;
        let mut expires = None;
        while let Some((name, value)) = parser.next_parameter()? {
            if !seen.insert(name.to_ascii_lowercase()) {
                return Err(SignatureError::Malformed);
            }
            if name.eq_ignore_ascii_case("keyId") {
                key_id = Some(require_quoted(value)?);
            } else if name.eq_ignore_ascii_case("algorithm") {
                algorithm = Some(require_quoted(value)?);
            } else if name.eq_ignore_ascii_case("headers") {
                let parsed: Vec<String> = require_quoted(value)?
                    .split_whitespace()
                    .map(str::to_ascii_lowercase)
                    .collect();
                if parsed.is_empty() {
                    return Err(SignatureError::Empty);
                }
                headers = Some(parsed);
            } else if name.eq_ignore_ascii_case("signature") {
                signature = Some(require_quoted(value)?);
            } else if name.eq_ignore_ascii_case("created") {
                created = Some(require_integer(value)?);
            } else if name.eq_ignore_ascii_case("expires") {
                expires = Some(require_integer(value)?);
            }
        }
        Ok(Self {
            key_id: key_id
                .filter(|id| !id.is_empty())
                .ok_or(SignatureError::Missing("keyId"))?,
            algorithm: algorithm.unwrap_or_else(|| "rsa-sha256".to_owned()),
            headers: headers.unwrap_or_else(|| vec!["date".to_owned()]),
            signature: signature
                .filter(|sig| !sig.is_empty())
                .ok_or(SignatureError::Missing("signature"))?,
            created,
            expires,
        })
    }

    /// The canonical string a signer signs.
    ///
    /// `request` is called with each lower-case header name in the declared order,
    /// except `(created)` and `(expires)`, which resolve from this signature's own
    /// `created` and `expires` parameters.
    ///
    /// # Errors
    /// [`SignatureError::Empty`] when no headers were declared, or
    /// [`SignatureError::Malformed`] when a declared header cannot be resolved.
    pub fn signing_string<F>(&self, mut request: F) -> Result<String, SignatureError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        if self.headers.is_empty() {
            return Err(SignatureError::Empty);
        }
        let mut lines = Vec::with_capacity(self.headers.len());
        for header in &self.headers {
            let lower;
            let name = if header.bytes().any(|b| b.is_ascii_uppercase()) {
                lower = header.to_ascii_lowercase();
                lower.as_str()
            } else {
                header.as_str()
            };
            let value = match name {
                "(created)" => self
                    .created
                    .map(|created| created.to_string())
                    .ok_or(SignatureError::Malformed)?,
                "(expires)" => self
                    .expires
                    .map(|expires| expires.to_string())
                    .ok_or(SignatureError::Malformed)?,
                _ => request(name).ok_or(SignatureError::Malformed)?,
            };
            lines.push(format!("{name}: {value}"));
        }
        Ok(lines.join("\n"))
    }
}

enum ParameterValue {
    Quoted(String),
    Token(String),
}

fn require_quoted(value: ParameterValue) -> Result<String, SignatureError> {
    match value {
        ParameterValue::Quoted(value) => Ok(value),
        ParameterValue::Token(_) => Err(SignatureError::Malformed),
    }
}

fn require_integer(value: ParameterValue) -> Result<i64, SignatureError> {
    let raw = match value {
        ParameterValue::Quoted(value) | ParameterValue::Token(value) => value,
    };
    raw.parse::<i64>().map_err(|_| SignatureError::Malformed)
}

struct ParameterParser<'a> {
    input: &'a str,
    position: usize,
}

impl<'a> ParameterParser<'a> {
    fn new(input: &'a str) -> Self {
        Self { input, position: 0 }
    }

    fn remaining(&self) -> &'a str {
        &self.input[self.position..]
    }

    fn skip_ows(&mut self) {
        while matches!(self.remaining().as_bytes().first(), Some(b' ' | b'\t')) {
            self.position += 1;
        }
    }

    fn parse_token(&mut self) -> Result<&'a str, SignatureError> {
        let start = self.position;
        while let Some(&byte) = self.remaining().as_bytes().first() {
            if is_http_token_byte(byte) {
                self.position += 1;
            } else {
                break;
            }
        }
        if self.position == start {
            return Err(SignatureError::Malformed);
        }
        Ok(&self.input[start..self.position])
    }

    fn parse_quoted(&mut self) -> Result<String, SignatureError> {
        if !self.remaining().starts_with('"') {
            return Err(SignatureError::Malformed);
        }
        self.position += 1;
        let mut value = String::new();
        loop {
            let Some(character) = self.remaining().chars().next() else {
                return Err(SignatureError::Malformed);
            };
            self.position += character.len_utf8();
            match character {
                '"' => return Ok(value),
                '\\' => {
                    let Some(escaped) = self.remaining().chars().next() else {
                        return Err(SignatureError::Malformed);
                    };
                    if escaped.is_control() && escaped != '\t' {
                        return Err(SignatureError::Malformed);
                    }
                    self.position += escaped.len_utf8();
                    value.push(escaped);
                }
                character if character.is_control() && character != '\t' => {
                    return Err(SignatureError::Malformed);
                }
                character => value.push(character),
            }
        }
    }

    fn next_parameter(&mut self) -> Result<Option<(&'a str, ParameterValue)>, SignatureError> {
        self.skip_ows();
        if self.remaining().is_empty() {
            return Ok(None);
        }
        let name = self.parse_token()?;
        self.skip_ows();
        if !self.remaining().starts_with('=') {
            return Err(SignatureError::Malformed);
        }
        self.position += 1;
        self.skip_ows();
        let value = if self.remaining().starts_with('"') {
            ParameterValue::Quoted(self.parse_quoted()?)
        } else {
            ParameterValue::Token(self.parse_token()?.to_owned())
        };
        self.skip_ows();
        match self.remaining().chars().next() {
            None => Ok(Some((name, value))),
            Some(',') => {
                self.position += 1;
                self.skip_ows();
                if self.remaining().is_empty() {
                    return Err(SignatureError::Malformed);
                }
                Ok(Some((name, value)))
            }
            Some(_) => Err(SignatureError::Malformed),
        }
    }
}

fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn strip_signature_scheme(header: &str) -> &str {
    let trimmed = header.trim();
    trimmed
        .split_once(char::is_whitespace)
        .filter(|(prefix, _)| prefix.eq_ignore_ascii_case("Signature"))
        .map_or(trimmed, |(_, rest)| rest.trim_start())
}

impl fmt::Display for HttpSignature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("keyId=")?;
        write_quoted(formatter, &self.key_id)?;
        formatter.write_str(",algorithm=")?;
        write_quoted(formatter, &self.algorithm)?;
        formatter.write_str(",headers=")?;
        write_quoted(formatter, &self.headers.join(" "))?;
        if let Some(created) = self.created {
            write!(formatter, ",created={created}")?;
        }
        if let Some(expires) = self.expires {
            write!(formatter, ",expires={expires}")?;
        }
        formatter.write_str(",signature=")?;
        write_quoted(formatter, &self.signature)
    }
}

fn write_quoted(formatter: &mut fmt::Formatter<'_>, value: &str) -> fmt::Result {
    if value.chars().any(char::is_control) {
        return Err(fmt::Error);
    }
    formatter.write_str("\"")?;
    for character in value.chars() {
        if matches!(character, '"' | '\\') {
            formatter.write_str("\\")?;
        }
        write!(formatter, "{character}")?;
    }
    formatter.write_str("\"")
}

/// A signer supplied by the host.
pub trait Signer: Send + Sync {
    /// Sign a canonical string.
    fn sign(&self, key_id: &str, algorithm: &str, message: &[u8])
    -> Result<String, SignatureError>;
}

/// A verifier supplied by the host.
pub trait Verifier: Send + Sync {
    /// Verify a canonical string.
    fn verify(
        &self,
        key_id: &str,
        algorithm: &str,
        message: &[u8],
        signature: &str,
    ) -> Result<(), SignatureError>;
}

/// RSA-SHA256 signing and verification.
///
/// Key custody stays with the host: this type only wraps a parsed key, it does
/// not fetch or persist one.
#[cfg(feature = "crypto")]
pub mod crypto {
    use base64::Engine as _;
    use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
    use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
    use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
    use rsa::signature::{SignatureEncoding, Signer as _, Verifier as _};
    use sha2::{Digest, Sha256};

    use super::{SignatureError, Signer, Verifier};

    /// An RSA private key that signs `rsa-sha256`.
    #[derive(Debug)]
    pub struct RsaSigner {
        key: SigningKey<Sha256>,
    }

    impl RsaSigner {
        /// Parse a PKCS#8 (`BEGIN PRIVATE KEY`) PEM private key.
        ///
        /// # Errors
        /// [`SignatureError::Crypto`] when the PEM or key is invalid.
        pub fn from_pkcs8_pem(pem: &str) -> Result<Self, SignatureError> {
            let key = rsa::RsaPrivateKey::from_pkcs8_pem(pem)
                .map_err(|error| SignatureError::Crypto(error.to_string()))?;
            Ok(Self::from_key(key))
        }

        /// Parse a PKCS#8 (`BEGIN PRIVATE KEY`) or PKCS#1 (`BEGIN RSA PRIVATE KEY`)
        /// PEM private key.
        ///
        /// # Errors
        /// [`SignatureError::Crypto`] when the PEM or key is invalid.
        pub fn from_private_key_pem(pem: &str) -> Result<Self, SignatureError> {
            let key = rsa::RsaPrivateKey::from_pkcs8_pem(pem)
                .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_pem(pem))
                .map_err(|error| SignatureError::Crypto(error.to_string()))?;
            Ok(Self::from_key(key))
        }

        fn from_key(key: rsa::RsaPrivateKey) -> Self {
            Self {
                key: SigningKey::new(key),
            }
        }
    }

    impl Signer for RsaSigner {
        fn sign(
            &self,
            _key_id: &str,
            algorithm: &str,
            message: &[u8],
        ) -> Result<String, SignatureError> {
            if algorithm != "rsa-sha256" {
                return Err(SignatureError::Algorithm(algorithm.to_owned()));
            }
            let signature = self.key.sign(message);
            Ok(base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()))
        }
    }

    /// An RSA public key that verifies `rsa-sha256` and `hs2019` (as RSA-SHA256).
    #[derive(Debug)]
    pub struct RsaVerifier {
        key: VerifyingKey<Sha256>,
    }

    impl RsaVerifier {
        /// Parse an SPKI (`BEGIN PUBLIC KEY`) or PKCS#1 (`BEGIN RSA PUBLIC KEY`) PEM public key.
        ///
        /// # Errors
        /// [`SignatureError::Crypto`] when the PEM or key is invalid.
        pub fn from_public_key_pem(pem: &str) -> Result<Self, SignatureError> {
            let key = rsa::RsaPublicKey::from_public_key_pem(pem)
                .or_else(|_| rsa::RsaPublicKey::from_pkcs1_pem(pem))
                .map_err(|error| SignatureError::Crypto(error.to_string()))?;
            Ok(Self {
                key: VerifyingKey::new(key),
            })
        }
    }

    impl Verifier for RsaVerifier {
        fn verify(
            &self,
            _key_id: &str,
            algorithm: &str,
            message: &[u8],
            signature: &str,
        ) -> Result<(), SignatureError> {
            if !algorithm.eq_ignore_ascii_case("rsa-sha256")
                && !algorithm.eq_ignore_ascii_case("hs2019")
            {
                return Err(SignatureError::Algorithm(algorithm.to_owned()));
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(signature)
                .map_err(|error| SignatureError::Crypto(error.to_string()))?;
            let signature = Signature::try_from(bytes.as_slice())
                .map_err(|error| SignatureError::Crypto(error.to_string()))?;
            self.key
                .verify(message, &signature)
                .map_err(|error| SignatureError::Crypto(error.to_string()))
        }
    }

    /// The `Digest` header value for a request body.
    #[must_use]
    pub fn body_digest(body: &[u8]) -> String {
        let digest = Sha256::digest(body);
        format!(
            "SHA-256={}",
            base64::engine::general_purpose::STANDARD.encode(digest)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "crypto")]
    const TEST_PRIVATE_KEY_PKCS8: &str = "\
-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCveGzqX/ppbzqJ
Y0jiuqi1GK2ToQj1Yx1HertvoQLFBN/TcV1F8sPebmg6gMHbuYZQJhZ+gLJ8gw9I
ZP10n+wKS8UgWK5yllQx/XoX6dQLVedn/qfTqx1egifGcEa6odqOPOViGqcqhy4R
kfjnV+DDQMa/480hIiXWr0cHmqM8iaeHYe6ilWr7FuMfSJJlxLfWedAXUacxBjsO
BgX6wtBNpYtQyyCqaEK9KgPCuj9wUx5bIRQTS0q+a0EufSeDxyQ834Kxmc5TGr7e
ooyK+o4wCofk8cYbOJ9Xo3JZaSf+zh9cVSZJrIyvrgGgp2lHxiVtw6cgEFWu/Cs8
uWb/4MxPAgMBAAECggEAHuBF6gfxfFQCLOK3lI3b2eH5yRxxAxzprgY+rSnb3uc4
q3ArRX+uT5mF5aV6dztyEvBgzOnAfoBhVA/ROZBabIVgroxsReWF8zXzIfoXQddf
3MDGr0xQ4qxsa1KeX4DTgGvewSCHgcg/pv/UmICyIClpz6I6GjZ0Cg7VpNTlHGWh
xPNldBR+OIIPf7ivAjMHyM9YEwiPDZznkQ6ZdyiIlaghE4EK+EIY/joo52MtcrAR
gtLrT8EvQ3Bwc60/0EnCmSnVMzggcZU/X/ZfH4REAUvOc/WT8ot9lOB9Zc/k9fAD
64IMpYJGO0Welcqa1YfT0oX7nHYuzOf/01jLbnbbYQKBgQDhmA8Q09ReSJb+ubMC
KseX1Agi4NihvM+RyHnexi4nPs//KnyCt/03i9kZSJg0goI+kElO/+rmus4Q6wpS
hS3ox8jd/qWFOlebDPZVPP/rUYORGvg494jQ7TOQMzzgI73qATh4vqmDUrPxC6oZ
hOyZ53fI3IQIdKG/oORP0Fxr5QKBgQDHHuSHJ2sh5bqWIKyXAPWfQiFiki9zmiFp
pmBSDhZlyls20w7OZqEBEAlGyn3trG2YbLWJKuWErWY52dT2nT4m4WkVLkNSYeSY
SwTELrx9RhFnNdybE+S55UkHZHq3E7GZWen4w2vpLz/+vzrsIOo1bb+cgBE/Cm4H
Mcu0jJ0cIwKBgGTn4QVD2t/5VCDH6zvy6qgM3T7Ml9lwXN/2bhypRIelXt/hnyPR
LGAmG4tlnz8NiTh2zXOaoPVnZTjICSv0Ch7vDffOKTc4a2sdFyn1SPt20ISdLZ49
imL5VnEPmhEfq5j5xsqrbaMh4P7WmtUjUbldgYTErgIiOR8/1h+lMVHJAoGAIQnV
LT+zHOq7LNG7EUsNdiFI3MwYp3u5c4gxjyvbN4R94fjfCgwpRr3cbCyI/HiRrqrK
7Dl736nNvmeQWGL6vwTDpMoKTY8EmOhJoCuJBtgrZw6ezfRdDSMoHNvlKJ9R5nnu
wmHac9RtL92W7zr+4WKWWmc9dVJLs1Hl1M1H/DUCgYEAzRnSpKy5zndx30QFrHSx
mnHCOp9IbIXA+V2r4a3YAJRcq7ifrjVQDfgJMPRfUiFvfhWP+yfp9WlTvzsE8LU8
oVmlDOVdsJ72O3ici71/2PSymBdtxU1yBpJO2V+RobnrNM/DjpvOGwrQd2sB2XOd
8gFepkGkt+GeKTydmqi4sic=
-----END PRIVATE KEY-----
";

    #[cfg(feature = "crypto")]
    const TEST_PRIVATE_KEY_PKCS1: &str = "\
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAr3hs6l/6aW86iWNI4rqotRitk6EI9WMdR3q7b6ECxQTf03Fd
RfLD3m5oOoDB27mGUCYWfoCyfIMPSGT9dJ/sCkvFIFiucpZUMf16F+nUC1XnZ/6n
06sdXoInxnBGuqHajjzlYhqnKocuEZH451fgw0DGv+PNISIl1q9HB5qjPImnh2Hu
opVq+xbjH0iSZcS31nnQF1GnMQY7DgYF+sLQTaWLUMsgqmhCvSoDwro/cFMeWyEU
E0tKvmtBLn0ng8ckPN+CsZnOUxq+3qKMivqOMAqH5PHGGzifV6NyWWkn/s4fXFUm
SayMr64BoKdpR8YlbcOnIBBVrvwrPLlm/+DMTwIDAQABAoIBAB7gReoH8XxUAizi
t5SN29nh+ckccQMc6a4GPq0p297nOKtwK0V/rk+ZheWlenc7chLwYMzpwH6AYVQP
0TmQWmyFYK6MbEXlhfM18yH6F0HXX9zAxq9MUOKsbGtSnl+A04Br3sEgh4HIP6b/
1JiAsiApac+iOho2dAoO1aTU5RxlocTzZXQUfjiCD3+4rwIzB8jPWBMIjw2c55EO
mXcoiJWoIROBCvhCGP46KOdjLXKwEYLS60/BL0NwcHOtP9BJwpkp1TM4IHGVP1/2
Xx+ERAFLznP1k/KLfZTgfWXP5PXwA+uCDKWCRjtFnpXKmtWH09KF+5x2Lszn/9NY
y25222ECgYEA4ZgPENPUXkiW/rmzAirHl9QIIuDYobzPkch53sYuJz7P/yp8grf9
N4vZGUiYNIKCPpBJTv/q5rrOEOsKUoUt6MfI3f6lhTpXmwz2VTz/61GDkRr4OPeI
0O0zkDM84CO96gE4eL6pg1Kz8QuqGYTsmed3yNyECHShv6DkT9Bca+UCgYEAxx7k
hydrIeW6liCslwD1n0IhYpIvc5ohaaZgUg4WZcpbNtMOzmahARAJRsp97axtmGy1
iSrlhK1mOdnU9p0+JuFpFS5DUmHkmEsExC68fUYRZzXcmxPkueVJB2R6txOxmVnp
+MNr6S8//r867CDqNW2/nIARPwpuBzHLtIydHCMCgYBk5+EFQ9rf+VQgx+s78uqo
DN0+zJfZcFzf9m4cqUSHpV7f4Z8j0SxgJhuLZZ8/DYk4ds1zmqD1Z2U4yAkr9Aoe
7w33zik3OGtrHRcp9Uj7dtCEnS2ePYpi+VZxD5oRH6uY+cbKq22jIeD+1prVI1G5
XYGExK4CIjkfP9YfpTFRyQKBgCEJ1S0/sxzquyzRuxFLDXYhSNzMGKd7uXOIMY8r
2zeEfeH43woMKUa93GwsiPx4ka6qyuw5e9+pzb5nkFhi+r8Ew6TKCk2PBJjoSaAr
iQbYK2cOns30XQ0jKBzb5SifUeZ57sJh2nPUbS/dlu86/uFillpnPXVSS7NR5dTN
R/w1AoGBAM0Z0qSsuc53cd9EBax0sZpxwjqfSGyFwPldq+Gt2ACUXKu4n641UA34
CTD0X1Ihb34Vj/sn6fVpU787BPC1PKFZpQzlXbCe9jt4nIu9f9j0spgXbcVNcgaS
TtlfkaG56zTPw46bzhsK0HdrAdlznfIBXqZBpLfhnik8nZqouLIn
-----END RSA PRIVATE KEY-----
";

    #[cfg(feature = "crypto")]
    const TEST_PUBLIC_KEY_SPKI: &str = "\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr3hs6l/6aW86iWNI4rqo
tRitk6EI9WMdR3q7b6ECxQTf03FdRfLD3m5oOoDB27mGUCYWfoCyfIMPSGT9dJ/s
CkvFIFiucpZUMf16F+nUC1XnZ/6n06sdXoInxnBGuqHajjzlYhqnKocuEZH451fg
w0DGv+PNISIl1q9HB5qjPImnh2HuopVq+xbjH0iSZcS31nnQF1GnMQY7DgYF+sLQ
TaWLUMsgqmhCvSoDwro/cFMeWyEUE0tKvmtBLn0ng8ckPN+CsZnOUxq+3qKMivqO
MAqH5PHGGzifV6NyWWkn/s4fXFUmSayMr64BoKdpR8YlbcOnIBBVrvwrPLlm/+DM
TwIDAQAB
-----END PUBLIC KEY-----
";

    #[cfg(feature = "crypto")]
    const TEST_PUBLIC_KEY_PKCS1: &str = "\
-----BEGIN RSA PUBLIC KEY-----
MIIBCgKCAQEAr3hs6l/6aW86iWNI4rqotRitk6EI9WMdR3q7b6ECxQTf03FdRfLD
3m5oOoDB27mGUCYWfoCyfIMPSGT9dJ/sCkvFIFiucpZUMf16F+nUC1XnZ/6n06sd
XoInxnBGuqHajjzlYhqnKocuEZH451fgw0DGv+PNISIl1q9HB5qjPImnh2HuopVq
+xbjH0iSZcS31nnQF1GnMQY7DgYF+sLQTaWLUMsgqmhCvSoDwro/cFMeWyEUE0tK
vmtBLn0ng8ckPN+CsZnOUxq+3qKMivqOMAqH5PHGGzifV6NyWWkn/s4fXFUmSayM
r64BoKdpR8YlbcOnIBBVrvwrPLlm/+DMTwIDAQAB
-----END RSA PUBLIC KEY-----
";

    #[test]
    fn parses_a_mastodon_signature_header() {
        let signature = HttpSignature::parse(
            r#"keyId="https://example.social/users/a#main-key",algorithm="rsa-sha256",headers="(request-target) host date digest",signature="abc""#,
        )
        .expect("signature");
        assert_eq!(signature.key_id, "https://example.social/users/a#main-key");
        assert_eq!(signature.algorithm, "rsa-sha256");
        assert_eq!(
            signature.headers,
            ["(request-target)", "host", "date", "digest"]
        );
        assert_eq!(signature.signature, "abc");
    }

    #[test]
    fn canonical_signing_string_keeps_header_order() {
        let signature =
            HttpSignature::parse(r#"keyId="k",headers="(request-target) host date",signature="s""#)
                .expect("signature");
        let message = signature
            .signing_string(|name| {
                Some(match name {
                    "(request-target)" => "post /inbox".to_owned(),
                    "host" => "example.social".to_owned(),
                    "date" => "Tue, 12 Nov 2026 03:00:00 GMT".to_owned(),
                    _ => return None,
                })
            })
            .expect("message");
        assert_eq!(
            message,
            "(request-target): post /inbox\nhost: example.social\ndate: Tue, 12 Nov 2026 03:00:00 GMT"
        );
    }

    #[test]
    fn display_round_trips_through_parse() {
        let header = r#"keyId="k",algorithm="rsa-sha256",headers="host date",signature="s""#;
        let signature = HttpSignature::parse(header).expect("signature");
        let parsed = HttpSignature::parse(&signature.to_string()).expect("round trip");
        assert_eq!(signature, parsed);
    }

    #[test]
    fn parses_authorization_signature_prefix() {
        let signature = HttpSignature::parse(
            r#"Signature keyId="https://example.social/users/a#main-key",algorithm="rsa-sha256",headers="(request-target) host date",signature="abc""#,
        )
        .expect("Signature-prefixed header");
        assert_eq!(signature.key_id, "https://example.social/users/a#main-key");
        assert_eq!(signature.headers, ["(request-target)", "host", "date"]);
        assert_eq!(signature.signature, "abc");

        let lowercase_prefix =
            HttpSignature::parse(r#"  signature   keyId="k",headers="date",signature="s""#)
                .expect("lowercase signature prefix with whitespace");
        assert_eq!(lowercase_prefix.key_id, "k");
        assert_eq!(lowercase_prefix.headers, ["date"]);
    }

    #[test]
    fn lowercases_header_names_on_parse_and_signing_string() {
        let signature = HttpSignature::parse(
            r#"keyId="k",headers="(Request-Target) Host Date Digest",signature="s""#,
        )
        .expect("signature");
        assert_eq!(
            signature.headers,
            ["(request-target)", "host", "date", "digest"]
        );

        let manual = HttpSignature {
            key_id: "k".to_owned(),
            algorithm: "rsa-sha256".to_owned(),
            headers: vec!["Host".to_owned(), "Date".to_owned()],
            signature: "s".to_owned(),
            created: None,
            expires: None,
        };
        let mut seen = Vec::new();
        let message = manual
            .signing_string(|name| {
                seen.push(name.to_owned());
                Some(match name {
                    "host" => "example.social".to_owned(),
                    "date" => "Tue, 12 Nov 2026 03:00:00 GMT".to_owned(),
                    _ => return None,
                })
            })
            .expect("signing string");
        assert_eq!(seen, ["host", "date"]);
        assert_eq!(
            message,
            "host: example.social\ndate: Tue, 12 Nov 2026 03:00:00 GMT"
        );
    }

    #[test]
    fn rejects_empty_headers_parameter() {
        let err = HttpSignature::parse(r#"keyId="k",headers="",signature="s""#).unwrap_err();
        assert!(matches!(err, SignatureError::Empty));

        let err = HttpSignature::parse(r#"keyId="k",headers="   ",signature="s""#).unwrap_err();
        assert!(matches!(err, SignatureError::Empty));
    }

    #[test]
    fn defaults_omitted_headers_to_date() {
        let signature = HttpSignature::parse(r#"keyId="k",signature="s""#).expect("signature");
        assert_eq!(signature.headers, ["date"]);
    }

    #[test]
    fn rejects_empty_key_id_or_signature() {
        let err = HttpSignature::parse(r#"keyId="",signature="s""#).unwrap_err();
        assert!(matches!(err, SignatureError::Missing("keyId")));

        let err = HttpSignature::parse(r#"keyId="k",signature="""#).unwrap_err();
        assert!(matches!(err, SignatureError::Missing("signature")));
    }

    #[test]
    fn parses_created_and_expires_parameters_and_pseudo_headers() {
        let signature = HttpSignature::parse(
            r#"keyId="k",algorithm="hs2019",created=1700000000,expires=1700000300,headers="(request-target) (created) (expires) host",signature="s""#,
        )
        .expect("signature");
        assert_eq!(signature.algorithm, "hs2019");
        assert_eq!(signature.created, Some(1_700_000_000));
        assert_eq!(signature.expires, Some(1_700_000_300));

        let message = signature
            .signing_string(|name| {
                Some(match name {
                    "(request-target)" => "post /inbox".to_owned(),
                    "host" => "example.social".to_owned(),
                    _ => return None,
                })
            })
            .expect("signing string");
        assert_eq!(
            message,
            "(request-target): post /inbox\n(created): 1700000000\n(expires): 1700000300\nhost: example.social"
        );

        let missing = HttpSignature::parse(r#"keyId="k",headers="(created)",signature="s""#)
            .expect("signature");
        assert!(matches!(
            missing.signing_string(|_| Some("unused".to_owned())),
            Err(SignatureError::Malformed)
        ));
    }

    #[test]
    fn rejects_duplicate_signature_parameters() {
        for header in [
            r#"keyId="k",keyId="other",headers="host",signature="s""#,
            r#"keyId="k",algorithm="rsa-sha256",algorithm="hs2019",headers="host",signature="s""#,
            r#"keyId="k",headers="host",headers="date",signature="s""#,
            r#"keyId="k",signature="s",signature="other""#,
            r#"keyId="k",created=1,created=2,headers="host",signature="s""#,
            r#"keyId="k",keyid="other",headers="host",signature="s""#,
        ] {
            let err = HttpSignature::parse(header).unwrap_err();
            assert!(
                matches!(err, SignatureError::Malformed),
                "header={header} should be rejected as malformed, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_malformed_parameters_and_control_characters() {
        for header in [
            "",
            r#"keyId=k,headers="host",signature="s""#,
            r#"keyId="k,headers="host",signature="s""#,
            r#"keyId="k",headers="host",signature="s","#,
            r#"keyId="k" headers="host",signature="s""#,
            r#"keyId="k",headers="host",signature="s",bad"#,
            "keyId=\"k\",headers=\"host\",signature=\"s\n\"",
            r#"keyId="k",created=not-a-number,headers="host",signature="s""#,
        ] {
            let err = HttpSignature::parse(header).unwrap_err();
            assert!(
                matches!(err, SignatureError::Malformed),
                "header={header:?} should be malformed, got {err:?}"
            );
        }
    }

    #[test]
    fn display_quotes_escapes_and_round_trips_created_and_expires() {
        use std::fmt::Write as _;

        let signature = HttpSignature {
            key_id: "https://example.social/users/a\\\"b#main-key".to_owned(),
            algorithm: "hs2019".to_owned(),
            headers: vec!["(request-target)".to_owned(), "host".to_owned()],
            signature: "a\\b\"c".to_owned(),
            created: Some(1_700_000_000),
            expires: Some(1_700_000_300),
        };
        let rendered = signature.to_string();
        assert!(rendered.contains(r#"keyId="https://example.social/users/a\\\"b#main-key""#));
        assert!(rendered.contains(",created=1700000000,expires=1700000300,"));
        let parsed = HttpSignature::parse(&rendered).expect("round trip");
        assert_eq!(signature, parsed);

        let injected = HttpSignature {
            key_id: "k\r\nX-Evil: 1".to_owned(),
            algorithm: "rsa-sha256".to_owned(),
            headers: vec!["host".to_owned()],
            signature: "s".to_owned(),
            created: None,
            expires: None,
        };
        let mut output = String::new();
        assert!(write!(&mut output, "{injected}").is_err());
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn signs_and_verifies_spki_and_pkcs1_keys() {
        use super::crypto::{RsaSigner, RsaVerifier};

        let signer = RsaSigner::from_pkcs8_pem(TEST_PRIVATE_KEY_PKCS8).expect("signer");
        let message = b"(request-target): post /inbox\nhost: example.social\ndate: Tue, 12 Nov 2026 03:00:00 GMT";
        let signature = signer
            .sign(
                "https://example.social/users/a#main-key",
                "rsa-sha256",
                message,
            )
            .expect("sign");

        let pkcs1_signer =
            RsaSigner::from_private_key_pem(TEST_PRIVATE_KEY_PKCS1).expect("pkcs1 signer");
        let pkcs1_signature = pkcs1_signer
            .sign(
                "https://example.social/users/a#main-key",
                "rsa-sha256",
                message,
            )
            .expect("sign with pkcs1");
        assert_eq!(
            pkcs1_signature, signature,
            "the same key must produce the same RSASSA-PKCS1-v1_5 signature"
        );
        let combined_signer = RsaSigner::from_private_key_pem(TEST_PRIVATE_KEY_PKCS8)
            .expect("pkcs8 signer via private-key loader");
        assert_eq!(
            combined_signer
                .sign(
                    "https://example.social/users/a#main-key",
                    "rsa-sha256",
                    message,
                )
                .expect("sign with pkcs8"),
            signature
        );

        let spki_verifier =
            RsaVerifier::from_public_key_pem(TEST_PUBLIC_KEY_SPKI).expect("spki verifier");
        spki_verifier
            .verify(
                "https://example.social/users/a#main-key",
                "rsa-sha256",
                message,
                &signature,
            )
            .expect("verify with spki");

        let pkcs1_verifier =
            RsaVerifier::from_public_key_pem(TEST_PUBLIC_KEY_PKCS1).expect("pkcs1 verifier");
        pkcs1_verifier
            .verify(
                "https://example.social/users/a#main-key",
                "rsa-sha256",
                message,
                &signature,
            )
            .expect("verify with pkcs1");

        for algorithm in ["hs2019", "HS2019", "RSA-SHA256", "Rsa-Sha256"] {
            spki_verifier
                .verify(
                    "https://example.social/users/a#main-key",
                    algorithm,
                    message,
                    &signature,
                )
                .unwrap_or_else(|error| panic!("algorithm {algorithm} should verify: {error}"));
        }

        let err = spki_verifier
            .verify(
                "https://example.social/users/a#main-key",
                "rsa-sha512",
                message,
                &signature,
            )
            .unwrap_err();
        assert!(matches!(err, SignatureError::Algorithm(algorithm) if algorithm == "rsa-sha512"));
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn rejects_invalid_public_key_pem() {
        use super::crypto::RsaVerifier;

        let err = RsaVerifier::from_public_key_pem("not a pem").unwrap_err();
        assert!(matches!(err, SignatureError::Crypto(_)));
    }

    #[cfg(feature = "crypto")]
    #[test]
    fn rejects_invalid_private_key_pem() {
        use super::crypto::RsaSigner;

        let err = RsaSigner::from_private_key_pem("not a pem").unwrap_err();
        assert!(matches!(err, SignatureError::Crypto(_)));
    }
}
