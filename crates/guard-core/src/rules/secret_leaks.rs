use std::{borrow::Cow, cmp::Reverse, ops::Range};

use regex::bytes::Regex;

use crate::{
    FindingKind, Findings, GuardError, HttpMessage, Location, Redacted, Rule, RuleId,
    SecurityFinding, Severity,
};

const ID: RuleId = RuleId::from_static("core.secret-leak");

/// Patterns for secrets, matched against raw bytes.
///
/// A pattern with a capture group is a weaker signal: the group is the secret,
/// and it is reported only if it contains a digit, which ordinary words lack.
///
/// The patterns are kept separate on purpose. Joined into one, a hostile body
/// could make each search scan far past the match it returns, which takes
/// quadratic time in total.
///
/// Specific patterns come first: when two match the same bytes, the earlier one
/// provides the label.
const PATTERNS: &[(&str, &str)] = &[
    // base64url of `{"` starts with `eyJ`. The signature may be empty.
    (
        "jwt",
        r"(?-u)\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*",
    ),
    ("aws-access-key", r"(?-u)\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    ("github-token", r"(?-u)\bgh[pousr]_[A-Za-z0-9]{36,}"),
    ("github-token", r"(?-u)\bgithub_pat_[A-Za-z0-9_]{22,}"),
    ("google-api-key", r"(?-u)\bAIza[A-Za-z0-9_-]{35}"),
    ("slack-token", r"(?-u)\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("stripe-key", r"(?-u)\b[rs]k_live_[A-Za-z0-9]{16,}"),
    // Used by several AI providers.
    ("sk-api-key", r"(?-u)\b(sk-[A-Za-z0-9_-]{20,})"),
    (
        "bearer-token",
        r"(?i-u)\bbearer(?: +|\+|%20)([A-Za-z0-9._~+/-]{16,}=*)",
    ),
    // `api_key=...`, `"apiKey": "..."` and similar
    (
        "generic-secret",
        r#"(?i-u)(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{16,})"#,
    ),
];

/// Reports API keys, JWTs and bearer tokens in the URL, headers and body.
///
/// Each finding has one of these labels: `jwt`, `aws-access-key`,
/// `github-token`, `google-api-key`, `slack-token`, `stripe-key`, `sk-api-key`,
/// `bearer-token` or `generic-secret`.
///
/// Headers that exist to carry credentials are not inspected: `Authorization`
/// and `Cookie` in requests, `Set-Cookie` in responses. Use
/// [`allow_request_header`](Self::allow_request_header) to add your own.
///
/// Matching works on raw bytes, so invalid UTF-8 is no obstacle. Compressed or
/// encoded content is not decoded; decompress a body before inspecting it.
///
/// ```
/// use guard_core::{Findings, GuardError, HttpMessage, HttpRequest, Location, Rule, SecretLeaks};
///
/// # fn main() -> Result<(), GuardError> {
/// let request = HttpRequest::new("GET", "/?key=AKIAIOSFODNN7EXAMPLE", &[], b"");
/// let mut findings = Findings::new();
/// SecretLeaks::new()?.inspect(&HttpMessage::Request(request), &mut findings)?;
///
/// assert_eq!(findings.as_slice()[0].location, Location::Url { span: 6..26 });
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SecretLeaks {
    id: RuleId,
    patterns: Vec<(&'static str, Regex)>,
    allowed_request_headers: Vec<Cow<'static, str>>,
}

impl SecretLeaks {
    /// Compiles the patterns. Create the rule once and reuse it.
    ///
    /// # Errors
    ///
    /// Returns [`GuardError::Rule`] if a pattern cannot be compiled.
    pub fn new() -> Result<Self, GuardError> {
        let patterns = PATTERNS
            .iter()
            .map(|&(label, pattern)| Ok((label, Regex::new(pattern)?)))
            .collect::<Result<_, _>>()
            .map_err(|error: regex::Error| GuardError::Rule {
                rule_id: ID,
                source: Box::new(error),
            })?;
        Ok(Self {
            id: ID,
            patterns,
            allowed_request_headers: vec!["Authorization".into(), "Cookie".into()],
        })
    }

    /// Stops inspecting a request header that is meant to carry a credential.
    ///
    /// ```
    /// use guard_core::{GuardError, SecretLeaks};
    ///
    /// # fn main() -> Result<(), GuardError> {
    /// let rule = SecretLeaks::new()?.allow_request_header("X-Api-Key");
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub fn allow_request_header(mut self, name: impl Into<Cow<'static, str>>) -> Self {
        self.allowed_request_headers.push(name.into());
        self
    }

    /// Returns the label and position of each secret in `haystack`, in order
    /// and without overlaps.
    fn find(&self, haystack: &[u8]) -> Vec<(&'static str, Range<usize>)> {
        let mut matches: Vec<(usize, Range<usize>)> = Vec::new();
        for (priority, (_, pattern)) in self.patterns.iter().enumerate() {
            for captures in pattern.captures_iter(haystack) {
                let span = match captures.get(1) {
                    Some(secret) if secret.as_bytes().iter().any(u8::is_ascii_digit) => {
                        secret.range()
                    }
                    Some(_) => continue,
                    None => match captures.get(0) {
                        Some(whole) => whole.range(),
                        None => continue,
                    },
                };
                matches.push((priority, span));
            }
        }

        // One secret can match several patterns, such as a JWT used as a
        // bearer token. Keep the longest match at the earliest position.
        matches.sort_unstable_by_key(|(priority, span)| (span.start, Reverse(span.end), *priority));
        let mut covered_to = 0;
        matches
            .into_iter()
            .filter_map(|(priority, span)| {
                if span.start < covered_to {
                    return None;
                }
                covered_to = span.end;
                let (label, _) = self.patterns.get(priority)?;
                Some((*label, span))
            })
            .collect()
    }

    fn report(
        &self,
        haystack: &[u8],
        findings: &mut Findings,
        location: impl Fn(Range<usize>) -> Location,
    ) {
        if findings.is_truncated() {
            return;
        }
        for (label, span) in self.find(haystack) {
            let Some(secret) = haystack.get(span.clone()) else {
                continue;
            };
            findings.push(
                SecurityFinding::new(
                    self.id.clone(),
                    FindingKind::SecretLeak,
                    Severity::High,
                    location(span),
                )
                .with_label(label)
                .with_evidence(Redacted::new(secret)),
            );
            if findings.is_truncated() {
                return;
            }
        }
    }
}

impl Rule for SecretLeaks {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn inspect(
        &self,
        message: &HttpMessage<'_>,
        findings: &mut Findings,
    ) -> Result<(), GuardError> {
        let is_request = if let HttpMessage::Request(request) = message {
            self.report(request.target.as_bytes(), findings, |span| Location::Url {
                span,
            });
            true
        } else {
            false
        };
        for header in message.headers() {
            let is_allowed = if is_request {
                self.allowed_request_headers
                    .iter()
                    .any(|name| header.is_named(name))
            } else {
                header.is_named("Set-Cookie")
            };
            if is_allowed {
                continue;
            }
            self.report(header.value, findings, |_| Location::Header {
                name: header.name.to_owned(),
            });
        }
        self.report(message.body(), findings, |span| Location::Body { span });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Header, HttpRequest, HttpResponse};

    const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";

    /// Returns the secrets found in `text`.
    fn secrets(text: &str) -> Vec<&str> {
        let rule = SecretLeaks::new().unwrap();
        rule.find(text.as_bytes())
            .into_iter()
            .map(|(_, span)| &text[span])
            .collect()
    }

    fn locations(message: HttpMessage<'_>) -> Vec<Location> {
        let mut findings = Findings::new();
        SecretLeaks::new()
            .unwrap()
            .inspect(&message, &mut findings)
            .unwrap();
        findings
            .into_vec()
            .into_iter()
            .map(|finding| finding.location)
            .collect()
    }

    #[test]
    fn detects_each_known_format() {
        // Built at run time so that secret scanners do not flag this file.
        let samples = [
            ("jwt", JWT.to_owned()),
            ("aws-access-key", AWS_KEY.to_owned()),
            ("github-token", format!("ghp_{}", "a1".repeat(18))),
            ("github-token", format!("github_pat_{}", "a1".repeat(20))),
            ("google-api-key", format!("AIza{}", "a".repeat(35))),
            ("slack-token", format!("xoxb-{}", "12345-abcde")),
            ("stripe-key", format!("sk_live_{}", "a1".repeat(12))),
            ("sk-api-key", format!("sk-{}", "a1".repeat(12))),
        ];
        let rule = SecretLeaks::new().unwrap();
        for (label, sample) in &samples {
            // The specific label wins over the context around the secret.
            for before in ["see ", "Bearer ", "api_key="] {
                let text = format!("{before}{sample}, after");
                let span = before.len()..before.len() + sample.len();
                assert_eq!(rule.find(text.as_bytes()), [(*label, span)], "{text}");
            }
        }
    }

    #[test]
    fn detects_secrets_by_context() {
        for text in [
            "Authorization: Bearer abcdef1234567890",
            "authorization=BEARER%20abcdef1234567890",
            "/callback?api_key=abcdef1234567890&page=1",
            r#"{"apiKey": "abcdef1234567890"}"#,
            "client-secret : 'abcdef1234567890'",
            "MY_SECRET_KEY=abcdef1234567890",
        ] {
            assert_eq!(secrets(text), ["abcdef1234567890"], "{text}");
        }
    }

    #[test]
    fn labels_secrets_known_only_by_context() {
        let rule = SecretLeaks::new().unwrap();
        let bearer = rule.find(b"Bearer abcdef1234567890");
        assert_eq!(bearer, [("bearer-token", 7..23)]);
        let assigned = rule.find(b"api_key=abcdef1234567890");
        assert_eq!(assigned, [("generic-secret", 8..24)]);
    }

    #[test]
    fn ignores_text_that_only_resembles_a_secret() {
        for text in [
            "",
            "the bearer responsibilities are listed below",
            r#"Bearer realm="example""#,
            "Bearer short1",
            "api_key=your-api-key-goes-here",
            "class=\"sk-loading-spinner-container\"",
            "task-1234567890123456789012345",
            "XAKIAIOSFODNN7EXAMPLE",
            "AKIAIOSFODNN7EXAMPLEX",
            "eyJhbGciOiJIUzI1NiJ9.not-a-token",
        ] {
            assert!(secrets(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_secret_matching_several_patterns_is_reported_once() {
        assert_eq!(secrets(&format!("Bearer {JWT}")), [JWT]);
        assert_eq!(secrets(&format!("api_key={JWT}")), [JWT]);
        assert_eq!(secrets(&format!("api_key={AWS_KEY}")), [AWS_KEY]);
    }

    #[test]
    fn reports_every_secret_in_order() {
        let text = format!("{JWT} {AWS_KEY} {JWT}");
        assert_eq!(secrets(&text), [JWT, AWS_KEY, JWT]);
    }

    #[test]
    fn finds_secrets_surrounded_by_invalid_utf8() {
        let body = [b"\xFF\xFE\xC3", AWS_KEY.as_bytes(), b"\x80\x00"].concat();
        let message = HttpMessage::Response(HttpResponse::new(200, &[], &body));
        assert_eq!(locations(message), [Location::Body { span: 3..23 }]);
    }

    #[test]
    fn inspects_url_headers_and_body() {
        let target = format!("/?k={AWS_KEY}");
        let headers = [Header::new("X-Debug", AWS_KEY.as_bytes())];
        let request = HttpRequest::new("GET", &target, &headers, AWS_KEY.as_bytes());
        assert_eq!(
            locations(HttpMessage::Request(request)),
            [
                Location::Url { span: 4..24 },
                Location::Header {
                    name: "X-Debug".to_owned()
                },
                Location::Body { span: 0..20 },
            ]
        );
    }

    /// Returns whether a JWT in this header is reported in a request and in a
    /// response.
    fn is_reported(rule: &SecretLeaks, name: &str) -> (bool, bool) {
        let headers = [Header::new(name, JWT.as_bytes())];
        let request = HttpMessage::Request(HttpRequest::new("GET", "/", &headers, b""));
        let response = HttpMessage::Response(HttpResponse::new(200, &headers, b""));
        let is_reported = |message| {
            let mut findings = Findings::new();
            rule.inspect(&message, &mut findings).unwrap();
            !findings.as_slice().is_empty()
        };
        (is_reported(request), is_reported(response))
    }

    #[test]
    fn credential_headers_are_exempt_in_their_own_direction() {
        let rule = SecretLeaks::new().unwrap();
        assert_eq!(is_reported(&rule, "authorization"), (false, true));
        assert_eq!(is_reported(&rule, "cookie"), (false, true));
        assert_eq!(is_reported(&rule, "set-cookie"), (true, false));
        assert_eq!(is_reported(&rule, "x-api-key"), (true, true));
    }

    #[test]
    fn allowed_header_is_added_to_the_defaults() {
        let rule = SecretLeaks::new()
            .unwrap()
            .allow_request_header("X-Api-Key");
        assert_eq!(is_reported(&rule, "x-api-key"), (false, true));
        assert_eq!(is_reported(&rule, "authorization"), (false, true));
    }
}
