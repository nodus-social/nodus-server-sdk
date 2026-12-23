//! Cursor pagination shared by timeline endpoints.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// RFC 3986 hex digits for percent-encoding a query value.
const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

/// Query parameters a Mastodon timeline accepts.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PageQuery {
    pub max_id: Option<String>,
    pub since_id: Option<String>,
    pub min_id: Option<String>,
    pub limit: Option<u32>,
    pub local: Option<bool>,
}

/// A page plus the cursor a client uses for the next request.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_max_id: Option<String>,
}

/// The RFC 8288 `Link` value Mastodon clients follow for pagination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkHeader(String);

impl LinkHeader {
    #[must_use]
    pub fn next(path: &str, max_id: &str, limit: u32) -> Self {
        let separator = if path.contains('?') { '&' } else { '?' };
        let mut header = String::new();
        header.push('<');
        header.push_str(path);
        header.push(separator);
        header.push_str("max_id=");
        push_query_value(&mut header, max_id);
        header.push_str("&limit=");
        header.push_str(&limit.to_string());
        header.push_str(">; rel=\"next\"");
        Self(header)
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Percent-encodes a query value so `&`, `;`, `>` and CR/LF cannot leave the
/// parameter or inject Link parameters or header lines.
fn push_query_value(out: &mut String, value: &str) {
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
        }
    }
}

#[cfg(test)]
mod tests;

impl<T: Serialize> Page<T> {
    #[must_use]
    pub fn into_json(self) -> Value {
        serde_json::to_value(self.items).unwrap_or(Value::Array(Vec::new()))
    }
}
