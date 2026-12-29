use std::{borrow::Cow, cmp::Reverse, error::Error, fmt, ops::Range};

use aho_corasick::{AhoCorasick, MatchKind};
use regex::bytes::Regex;

use crate::{
    BodyFindingDraft, BodyFindingSink, BodyScanner, FindingKind, Findings, GuardError, HttpMessage,
    Location, OverlapRequirement, Redacted, Rule, RuleId, SecurityFinding, Severity,
};

const ID: RuleId = RuleId::from_static("core.secret-leak");

struct Pattern {
    label: &'static str,
    regex: &'static str,
    /// Every match contains at least one of these, in this exact case. Empty if
    /// the pattern ignores case, and then it always runs.
    literals: &'static [&'static [u8]],
}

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
const PATTERNS: &[Pattern] = &[
    // base64url of `{"` starts with `eyJ`. The signature may be empty.
    Pattern {
        label: "jwt",
        regex: r"(?-u)\beyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*",
        literals: &[b"eyJ"],
    },
    Pattern {
        label: "aws-access-key",
        regex: r"(?-u)\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
        literals: &[b"AKIA", b"ASIA"],
    },
    Pattern {
        label: "github-token",
        regex: r"(?-u)\bgh[pousr]_[A-Za-z0-9]{36,}",
        literals: &[b"ghp_", b"gho_", b"ghu_", b"ghs_", b"ghr_"],
    },
    Pattern {
        label: "github-token",
        regex: r"(?-u)\bgithub_pat_[A-Za-z0-9_]{22,}",
        literals: &[b"github_pat_"],
    },
    Pattern {
        label: "google-api-key",
        regex: r"(?-u)\bAIza[A-Za-z0-9_-]{35}",
        literals: &[b"AIza"],
    },
    Pattern {
        label: "slack-token",
        regex: r"(?-u)\bxox[abprs]-[A-Za-z0-9-]{10,}",
        literals: &[b"xoxa-", b"xoxb-", b"xoxp-", b"xoxr-", b"xoxs-"],
    },
    Pattern {
        label: "stripe-key",
        regex: r"(?-u)\b[rs]k_live_[A-Za-z0-9]{16,}",
        literals: &[b"rk_live_", b"sk_live_"],
    },
    // Used by several AI providers.
    Pattern {
        label: "sk-api-key",
        regex: r"(?-u)\b(sk-[A-Za-z0-9_-]{20,})",
        literals: &[b"sk-"],
    },
    Pattern {
        label: "bearer-token",
        regex: r"(?i-u)\bbearer(?: +|\+|%20)([A-Za-z0-9._~+/-]{16,}=*)",
        literals: &[],
    },
    // `api_key=...`, `"apiKey": "..."` and similar
    Pattern {
        label: "generic-secret",
        regex: r#"(?i-u)(?:api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token)["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{16,})"#,
        literals: &[],
    },
];

#[derive(Clone)]
struct CompiledPattern {
    label: &'static str,
    regex: Regex,
    has_literals: bool,
}

/// The words that the `generic-secret` pattern looks for, in lower case.
const KEYWORDS: &[&[u8]] = &[
    b"apikey",
    b"api_key",
    b"api-key",
    b"clientsecret",
    b"client_secret",
    b"client-secret",
    b"secretkey",
    b"secret_key",
    b"secret-key",
    b"accesstoken",
    b"access_token",
    b"access-token",
];

const BEARER: &[u8] = b"bearer";

/// Splits off the longest end that consists of matching bytes only.
fn split_end(bytes: &[u8], matches: impl Fn(&u8) -> bool) -> (&[u8], &[u8]) {
    let start = bytes
        .iter()
        .rposition(|byte| !matches(byte))
        .map_or(0, |last| last + 1);
    bytes.split_at(start)
}

fn ends_with_ignore_case(bytes: &[u8], suffix: &[u8]) -> bool {
    bytes
        .len()
        .checked_sub(suffix.len())
        .and_then(|start| bytes.get(start..))
        .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

/// One secret in a haystack.
#[derive(Debug, PartialEq, Eq)]
struct SecretMatch {
    label: &'static str,
    /// The secret itself.
    span: Range<usize>,
    /// The secret and the words it was recognized by.
    context: Range<usize>,
}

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
#[derive(Clone)]
pub struct SecretLeaks {
    id: RuleId,
    patterns: Vec<CompiledPattern>,
    /// Finds the literals of all patterns in one pass.
    literals: AhoCorasick,
    allowed_request_headers: Vec<Cow<'static, str>>,
}

impl SecretLeaks {
    /// Compiles the patterns. Create the rule once and reuse it.
    ///
    /// # Errors
    ///
    /// Returns [`GuardError::Rule`] if a pattern cannot be compiled.
    pub fn new() -> Result<Self, GuardError> {
        Self::compile().map_err(|source| GuardError::Rule {
            rule_id: ID,
            source,
        })
    }

    fn compile() -> Result<Self, Box<dyn Error + Send + Sync>> {
        let patterns = PATTERNS
            .iter()
            .map(|pattern| {
                Ok(CompiledPattern {
                    label: pattern.label,
                    regex: Regex::new(pattern.regex)?,
                    has_literals: !pattern.literals.is_empty(),
                })
            })
            .collect::<Result<_, regex::Error>>()?;
        // Only a case-sensitive, leftmost search is vectorized. Ignoring case or
        // using the default match kind makes it several times slower than the
        // patterns it is meant to save.
        let literals = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .build(PATTERNS.iter().flat_map(|pattern| pattern.literals))?;
        Ok(Self {
            id: ID,
            patterns,
            literals,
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

    /// Returns where a secret may start that is not complete at the end of
    /// `window`. It looks at the end only and errs on the side of a result.
    fn partial_secret_start(&self, window: &[u8]) -> Option<usize> {
        let is_token = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
        let is_word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
        let is_space = |byte: &u8| byte.is_ascii_whitespace() || *byte == b'\x0B';

        // A known prefix, and nothing after it that would end the secret.
        let (before, run) = split_end(window, |byte| is_token(byte) || *byte == b'.');
        let known = self
            .literals
            .find_iter(run)
            .map(|literal| before.len() + literal.start())
            .find(|start| {
                let previous = start.checked_sub(1).and_then(|index| window.get(index));
                !previous.is_some_and(is_word)
            });

        // `api_key = "abc`
        let (before, _) = split_end(window, is_token);
        let (name, separator) = split_end(before, |byte| {
            is_space(byte) || matches!(byte, b'"' | b'\'' | b':' | b'=')
        });
        let assigned = KEYWORDS
            .iter()
            .find(|keyword| !separator.is_empty() && ends_with_ignore_case(name, keyword))
            .map(|keyword| name.len() - keyword.len());

        // `Bearer   abc`, `bearer%20abc` or `bearer+abc`
        let (before, run) = split_end(window, |byte| {
            is_token(byte) || matches!(byte, b'.' | b'~' | b'+' | b'/' | b'%')
        });
        let (scheme, spaces) = split_end(before, |byte| *byte == b' ');
        let bearer = if !spaces.is_empty() && ends_with_ignore_case(scheme, BEARER) {
            Some(scheme.len() - BEARER.len())
        } else {
            run.windows(BEARER.len() + 1)
                .position(|bytes| {
                    bytes.split_last().is_some_and(|(separator, word)| {
                        matches!(separator, b'+' | b'%') && word.eq_ignore_ascii_case(BEARER)
                    })
                })
                .map(|start| before.len() + start)
        };

        [known, assigned, bearer].into_iter().flatten().min()
    }

    /// Returns the secrets in `haystack`, in order and without overlaps.
    fn find_secrets(&self, haystack: &[u8]) -> Vec<SecretMatch> {
        self.find_with(haystack, self.literals.is_match(haystack))
    }

    /// Skips the patterns that have literals unless `is_literal_present`.
    fn find_with(&self, haystack: &[u8], is_literal_present: bool) -> Vec<SecretMatch> {
        let mut matches: Vec<(usize, SecretMatch)> = Vec::new();
        for (priority, pattern) in self.patterns.iter().enumerate() {
            if pattern.has_literals && !is_literal_present {
                continue;
            }
            let label = pattern.label;
            for captures in pattern.regex.captures_iter(haystack) {
                let Some(whole) = captures.get(0) else {
                    continue;
                };
                let span = match captures.get(1) {
                    Some(secret) if secret.as_bytes().iter().any(u8::is_ascii_digit) => {
                        secret.range()
                    }
                    Some(_) => continue,
                    None => whole.range(),
                };
                let context = whole.range();
                matches.push((
                    priority,
                    SecretMatch {
                        label,
                        span,
                        context,
                    },
                ));
            }
        }

        // One secret can match several patterns, such as a JWT used as a
        // bearer token. Keep the longest match at the earliest position.
        matches.sort_unstable_by_key(|(priority, found)| {
            (found.span.start, Reverse(found.span.end), *priority)
        });
        let mut covered_to = 0;
        matches
            .into_iter()
            .filter_map(|(_, found)| {
                if found.span.start < covered_to {
                    return None;
                }
                covered_to = found.span.end;
                Some(found)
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
        for SecretMatch { label, span, .. } in self.find_secrets(haystack) {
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

// The automaton would print its whole state table.
impl fmt::Debug for SecretLeaks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretLeaks")
            .field("id", &self.id)
            .field("allowed_request_headers", &self.allowed_request_headers)
            .finish_non_exhaustive()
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
        let body = message.body();
        self.scan_window(body, &mut BodyFindingSink::new(&self.id, body, findings))
    }

    fn body_scanner(&self) -> Option<&dyn BodyScanner> {
        Some(self)
    }
}

impl BodyScanner for SecretLeaks {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn overlap_requirement(&self) -> OverlapRequirement {
        // Most tokens have a minimum length but no maximum.
        OverlapRequirement::Unbounded
    }

    // No `prefilter_literals`: the rule has a faster filter of its own.

    fn scan_window(&self, window: &[u8], sink: &mut BodyFindingSink<'_>) -> Result<(), GuardError> {
        if sink.is_truncated() {
            return Ok(());
        }
        if sink.has_next_window() {
            if let Some(start) = self.partial_secret_start(window) {
                sink.record_partial(start);
            }
        }
        for found in self.find_secrets(window) {
            let draft = BodyFindingDraft::new(FindingKind::SecretLeak, Severity::High)
                .with_label(found.label)
                .with_context(found.context);
            sink.record(found.span, draft);
            if sink.is_truncated() {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Header, HttpRequest, HttpResponse};

    const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";

    impl SecretLeaks {
        /// Returns the label and position of each secret.
        fn find(&self, haystack: &[u8]) -> Vec<(&'static str, Range<usize>)> {
            self.find_secrets(haystack)
                .into_iter()
                .map(|found| (found.label, found.span))
                .collect()
        }
    }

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

    #[test]
    fn context_covers_the_words_before_the_secret() {
        let rule = SecretLeaks::new().unwrap();
        let context = |text: &str| rule.find_secrets(text.as_bytes())[0].context.clone();

        assert_eq!(context("a Bearer abcdef1234567890 b"), 2..25);
        assert_eq!(context("?api_key=abcdef1234567890"), 1..25);
        assert_eq!(context(&format!("k {AWS_KEY}")), 2..22);
    }

    /// Joins random fragments of secrets, so that near misses are common.
    #[test]
    fn every_match_contains_a_literal_of_its_pattern() {
        const FRAGMENTS: &[&str] = &[
            "eyJhbGciOi.",
            "eyJ",
            "eYj",
            "hbGciOi",
            ".",
            "AKIA",
            "asia",
            "ASIA",
            "IOSFODNN7EXAMPLE",
            "ghp_",
            "gho_",
            "ghu_",
            "ghs_",
            "ghr_",
            "GHP_",
            "github_pat_",
            "AIza",
            "aiza",
            "xoxa-",
            "xoxb-",
            "xoxp-",
            "xoxr-",
            "xoxs-",
            "sk_live_",
            "rk_live_",
            "sk-",
            "SK-",
            "Bearer",
            "bEARER",
            "%20",
            "+",
            " ",
            "api",
            "API",
            "client",
            "secret",
            "Secret",
            "access",
            "token",
            "key",
            "Key",
            "_",
            "-",
            "=",
            ":",
            "\"",
            "'",
            "a1",
            "a1b2c3d4e5f6a7b8c9d0",
            "\n",
            "\u{212A}",
        ];
        let regexes: Vec<_> = PATTERNS
            .iter()
            .map(|pattern| Regex::new(pattern.regex).unwrap())
            .collect();
        let mut matches = vec![0; PATTERNS.len()];
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        for _ in 0..20_000 {
            let mut text = String::new();
            for _ in 0..24 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text.push_str(FRAGMENTS[(state % FRAGMENTS.len() as u64) as usize]);
            }
            for (index, (pattern, regex)) in PATTERNS.iter().zip(&regexes).enumerate() {
                for found in regex.find_iter(text.as_bytes()) {
                    matches[index] += 1;
                    let has_literal = pattern.literals.iter().any(|literal| {
                        found
                            .as_bytes()
                            .windows(literal.len())
                            .any(|bytes| bytes == *literal)
                    });
                    assert!(has_literal || pattern.literals.is_empty(), "{text}");
                }
            }
        }
        // Otherwise the test would prove nothing about some pattern.
        assert!(matches.iter().all(|&count| count > 0), "{matches:?}");
    }

    #[test]
    fn patterns_that_ignore_case_run_without_any_literal() {
        let rule = SecretLeaks::new().unwrap();
        for text in ["BEARER abcdef1234567890", "Api-Key=abcdef1234567890"] {
            assert!(!rule.literals.is_match(text));
            assert_eq!(secrets(text), ["abcdef1234567890"], "{text}");
        }
    }

    #[test]
    fn recognizes_secrets_that_are_not_complete_yet() {
        let rule = SecretLeaks::new().unwrap();
        for (text, start) in [
            ("a eyJhbGciOi", Some(2)),
            ("a eyJhbGciOi.eyJzdWI", Some(2)),
            ("eyJhbGciOi.", Some(0)),
            ("a=eyJhbGciOi.eyJzdWI", Some(2)),
            ("x Bearer    ", Some(2)),
            ("x BEARER    abc", Some(2)),
            ("{\"apiKey\"  :  \"", Some(2)),
            ("MY_SECRET_KEY = \x0B\n ab", Some(3)),
            // The earliest one counts.
            ("api_key=eyJhbGciOi", Some(0)),
            ("a sk-abcdef", Some(2)),
            ("a bearer+abc", Some(2)),
            ("a bearer%20abc", Some(2)),
            ("", None),
            ("eyJhbGciOi.eyJzdWI and more", None),
            ("xeyJhbGciOi", None),
            ("bearer", None),
            ("api_key", None),
            ("some   spaces   ", None),
            ("aGVsbG8+/d29ybGQ", None),
        ] {
            assert_eq!(rule.partial_secret_start(text.as_bytes()), start, "{text}");
        }
    }

    #[test]
    fn debug_is_short() {
        assert!(format!("{:?}", SecretLeaks::new().unwrap()).len() < 200);
    }
}
