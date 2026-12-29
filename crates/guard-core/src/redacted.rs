use std::fmt;

/// Secrets shorter than this are hidden completely.
const MIN_LEN_FOR_PREFIX: usize = 16;
/// How many leading bytes of a longer secret stay visible.
const VISIBLE_PREFIX: usize = 4;

/// A masked description of sensitive bytes.
///
/// The original bytes are never stored, so this type is safe to log. Input of
/// 16 bytes or more keeps its first 4 bytes visible if they are printable
/// ASCII. Everything else shows only its length.
///
/// ```
/// use guard_core::Redacted;
///
/// assert_eq!(Redacted::new(b"AKIAIOSFODNN7EXAMPLE").as_str(), "AKIA…[20 bytes]");
/// assert_eq!(Redacted::new(b"hunter2").as_str(), "…[7 bytes]");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Redacted {
    text: String,
    secret_len: usize,
}

impl Redacted {
    /// Masks `secret`. This is the only way to create a `Redacted`.
    #[must_use]
    pub fn new(secret: &[u8]) -> Self {
        let secret_len = secret.len();
        let prefix = secret
            .get(..VISIBLE_PREFIX)
            .filter(|prefix| {
                secret_len >= MIN_LEN_FOR_PREFIX && prefix.iter().all(u8::is_ascii_graphic)
            })
            .and_then(|prefix| std::str::from_utf8(prefix).ok())
            .unwrap_or_default();
        Self::render(prefix, secret_len)
    }

    /// Drops the visible prefix, leaving only the length.
    pub(crate) fn hide_prefix(&mut self) {
        *self = Self::render("", self.secret_len);
    }

    fn render(prefix: &str, secret_len: usize) -> Self {
        Self {
            text: format!("{prefix}…[{secret_len} bytes]"),
            secret_len,
        }
    }

    /// Returns the masked text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shows_prefix_only_from_the_minimum_length() {
        assert_eq!(Redacted::new(&[b'a'; 15]).as_str(), "…[15 bytes]");
        assert_eq!(Redacted::new(&[b'a'; 16]).as_str(), "aaaa…[16 bytes]");
    }

    #[test]
    fn hides_empty_and_shorter_than_prefix_input() {
        assert_eq!(Redacted::new(b"").as_str(), "…[0 bytes]");
        assert_eq!(Redacted::new(b"abc").as_str(), "…[3 bytes]");
    }

    #[test]
    fn hides_prefix_that_is_not_printable_ascii() {
        assert_eq!(Redacted::new(&[0xFF; 20]).as_str(), "…[20 bytes]");
        // A newline could forge log lines.
        assert_eq!(
            Redacted::new(b"ab\ncdefghijklmnopqr").as_str(),
            "…[19 bytes]"
        );
    }

    #[test]
    fn hiding_the_prefix_keeps_the_length() {
        let mut redacted = Redacted::new(b"AKIAIOSFODNN7EXAMPLE");
        redacted.hide_prefix();

        assert_eq!(redacted.as_str(), "…[20 bytes]");
    }

    #[test]
    fn debug_and_display_do_not_reveal_the_rest() {
        let redacted = Redacted::new(b"AKIAIOSFODNN7EXAMPLE");

        assert_eq!(redacted.to_string(), "AKIA…[20 bytes]");
        assert!(!format!("{redacted:?}").contains("IOSFODNN7"));
    }
}
