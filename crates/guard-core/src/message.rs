use std::fmt;

/// An HTTP header borrowed from the caller.
///
/// The value is raw bytes because HTTP does not guarantee that it is UTF-8.
/// The `Debug` output shows the length of the value, never its content.
///
/// ```
/// use guard_core::Header;
///
/// let header = Header::new("Authorization", b"Bearer top-secret");
/// assert!(header.is_named("authorization"));
/// assert!(!format!("{header:?}").contains("top-secret"));
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Header<'a> {
    /// Header name, in the case the caller received it.
    pub name: &'a str,
    /// Raw header value.
    pub value: &'a [u8],
}

impl<'a> Header<'a> {
    /// Creates a header from borrowed parts.
    #[must_use]
    pub const fn new(name: &'a str, value: &'a [u8]) -> Self {
        Self { name, value }
    }

    /// Returns whether the header has this name, ignoring ASCII case.
    #[must_use]
    pub fn is_named(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }
}

impl fmt::Debug for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// An HTTP request borrowed from the caller.
///
/// The `Debug` output shows the lengths of the target and body, never their
/// content, because both can carry secrets.
///
/// ```
/// use guard_core::HttpRequest;
///
/// let request = HttpRequest::new("GET", "/items?page=2", &[], b"");
/// assert_eq!(request.target, "/items?page=2");
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpRequest<'a> {
    /// Request method, such as `GET`.
    pub method: &'a str,
    /// Request target as sent, including any query string.
    pub target: &'a str,
    /// Headers in the order received. Names may repeat.
    pub headers: &'a [Header<'a>],
    /// Raw request body.
    pub body: &'a [u8],
}

impl<'a> HttpRequest<'a> {
    /// Creates a request from borrowed parts.
    #[must_use]
    pub const fn new(
        method: &'a str,
        target: &'a str,
        headers: &'a [Header<'a>],
        body: &'a [u8],
    ) -> Self {
        Self {
            method,
            target,
            headers,
            body,
        }
    }
}

impl fmt::Debug for HttpRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("target_len", &self.target.len())
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// An HTTP response borrowed from the caller.
///
/// The `Debug` output shows the length of the body, never its content.
///
/// ```
/// use guard_core::HttpResponse;
///
/// let response = HttpResponse::new(204, &[], b"");
/// assert_eq!(response.status, 204);
/// ```
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpResponse<'a> {
    /// Status code. The value is not validated.
    pub status: u16,
    /// Headers in the order received. Names may repeat.
    pub headers: &'a [Header<'a>],
    /// Raw response body.
    pub body: &'a [u8],
}

impl<'a> HttpResponse<'a> {
    /// Creates a response from borrowed parts.
    #[must_use]
    pub const fn new(status: u16, headers: &'a [Header<'a>], body: &'a [u8]) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }
}

impl fmt::Debug for HttpResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// The message a [`Rule`](crate::Rule) inspects.
///
/// ```
/// use guard_core::{HttpMessage, HttpRequest};
///
/// let body = vec![0xFF, 0x00]; // not UTF-8, still valid input
/// let message = HttpMessage::Request(HttpRequest::new("POST", "/", &[], &body));
/// assert_eq!(message.body(), &body);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum HttpMessage<'a> {
    /// A message from client to server.
    Request(HttpRequest<'a>),
    /// A message from server to client.
    Response(HttpResponse<'a>),
}

impl<'a> HttpMessage<'a> {
    /// Returns the headers of the request or response.
    #[must_use]
    pub const fn headers(&self) -> &'a [Header<'a>] {
        match self {
            Self::Request(request) => request.headers,
            Self::Response(response) => response.headers,
        }
    }

    /// Returns the raw body of the request or response.
    #[must_use]
    pub const fn body(&self) -> &'a [u8] {
        match self {
            Self::Request(request) => request.body,
            Self::Response(response) => response.body,
        }
    }

    /// Returns the same message with another body.
    pub(crate) const fn with_body(self, body: &'a [u8]) -> Self {
        match self {
            Self::Request(request) => Self::Request(HttpRequest { body, ..request }),
            Self::Response(response) => Self::Response(HttpResponse { body, ..response }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_non_utf8_header_and_body() {
        let headers = [Header::new("X-Raw", &[0xFF, 0xFE])];
        let message = HttpMessage::Response(HttpResponse::new(200, &headers, &[0xC3, 0x28]));

        assert_eq!(message.headers()[0].value, [0xFF, 0xFE]);
        assert_eq!(message.body(), [0xC3, 0x28]);
    }

    #[test]
    fn body_is_borrowed_not_copied() {
        let body = vec![1, 2, 3];
        let message = HttpMessage::Request(HttpRequest::new("POST", "/", &[], &body));

        assert!(std::ptr::eq(message.body(), body.as_slice()));
    }

    #[test]
    fn header_name_ignores_ascii_case_only() {
        let header = Header::new("Content-Type", b"");

        assert!(header.is_named("CONTENT-TYPE"));
        assert!(!header.is_named("Content-Typ"));
        assert!(!header.is_named(""));
    }

    #[test]
    fn debug_hides_every_place_a_secret_can_be() {
        let headers = [Header::new("Authorization", b"Bearer SECRET")];
        let request = HttpRequest::new("GET", "/?key=SECRET", &headers, b"SECRET");
        let response = HttpResponse::new(200, &headers, b"SECRET");

        for message in [
            HttpMessage::Request(request),
            HttpMessage::Response(response),
        ] {
            let output = format!("{message:?}");
            // Byte slices would be printed as numbers, so check for those too.
            let as_numbers = "83, 69, 67, 82, 69, 84";
            assert!(!output.contains("SECRET"), "{output}");
            assert!(!output.contains(as_numbers), "{output}");
            assert!(output.contains("Authorization"), "{output}");
        }
    }
}
