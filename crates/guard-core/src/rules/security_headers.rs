use crate::{
    FindingKind, Findings, GuardError, Header, HttpMessage, Location, Rule, RuleId,
    SecurityFinding, Severity,
};

const ID: RuleId = RuleId::from_static("core.security-headers");

/// Reports security headers that a response should have but does not.
///
/// | Header | Expected on |
/// |---|---|
/// | `X-Content-Type-Options` | every response |
/// | `Strict-Transport-Security` | every response, see [`without_hsts`](Self::without_hsts) |
/// | `Content-Security-Policy` | HTML responses |
///
/// Only the presence of a header is checked, not its value.
///
/// ```
/// use guard_core::{Findings, GuardError, HttpMessage, HttpResponse, Rule, SecurityHeaders};
///
/// # fn main() -> Result<(), GuardError> {
/// let message = HttpMessage::Response(HttpResponse::new(200, &[], b"{}"));
/// let mut findings = Findings::new();
/// SecurityHeaders::new().inspect(&message, &mut findings)?;
///
/// assert_eq!(findings.as_slice().len(), 2); // no CSP finding: not HTML
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SecurityHeaders {
    id: RuleId,
    check_hsts: bool,
}

impl SecurityHeaders {
    /// Creates the rule with every check enabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            id: ID,
            check_hsts: true,
        }
    }

    /// Stops expecting `Strict-Transport-Security`.
    ///
    /// Use this for traffic served over plain HTTP, where browsers ignore that
    /// header.
    #[must_use]
    pub const fn without_hsts(mut self) -> Self {
        self.check_hsts = false;
        self
    }
}

impl Default for SecurityHeaders {
    fn default() -> Self {
        Self::new()
    }
}

impl Rule for SecurityHeaders {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn inspect(
        &self,
        message: &HttpMessage<'_>,
        findings: &mut Findings,
    ) -> Result<(), GuardError> {
        let HttpMessage::Response(response) = message else {
            return Ok(());
        };
        let headers = response.headers;

        let expected = [
            ("X-Content-Type-Options", Severity::Low, true),
            (
                "Strict-Transport-Security",
                Severity::Medium,
                self.check_hsts,
            ),
            (
                "Content-Security-Policy",
                Severity::Medium,
                is_html(headers),
            ),
        ];
        for (name, severity, applies) in expected {
            if applies && !headers.iter().any(|header| header.is_named(name)) {
                findings.push(SecurityFinding::new(
                    self.id.clone(),
                    FindingKind::MissingHeader,
                    severity,
                    Location::Header {
                        name: name.to_owned(),
                    },
                ));
            }
        }
        Ok(())
    }

    fn needs_body(&self) -> bool {
        false
    }
}

fn is_html(headers: &[Header<'_>]) -> bool {
    headers
        .iter()
        .filter(|header| header.is_named("Content-Type"))
        .filter_map(|header| header.value.split(|&byte| byte == b';').next())
        .map(<[u8]>::trim_ascii)
        .any(|media_type| {
            media_type.eq_ignore_ascii_case(b"text/html")
                || media_type.eq_ignore_ascii_case(b"application/xhtml+xml")
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HttpRequest, HttpResponse};

    fn missing(rule: &SecurityHeaders, headers: &[Header<'_>]) -> Vec<String> {
        let mut findings = Findings::new();
        let message = HttpMessage::Response(HttpResponse::new(200, headers, b""));
        rule.inspect(&message, &mut findings).unwrap();
        findings
            .into_vec()
            .into_iter()
            .map(|finding| {
                assert_eq!(finding.kind, FindingKind::MissingHeader);
                match finding.location {
                    Location::Header { name } => name,
                    other => panic!("unexpected location {other:?}"),
                }
            })
            .collect()
    }

    #[test]
    fn html_needs_all_three_headers() {
        for content_type in [
            "text/html",
            "Text/HTML; charset=utf-8",
            " text/html ;x=y",
            "application/xhtml+xml",
        ] {
            let headers = [Header::new("content-type", content_type.as_bytes())];
            assert_eq!(
                missing(&SecurityHeaders::new(), &headers),
                [
                    "X-Content-Type-Options",
                    "Strict-Transport-Security",
                    "Content-Security-Policy",
                ],
                "{content_type}"
            );
        }
    }

    #[test]
    fn csp_is_not_expected_outside_html() {
        for content_type in [&b"application/json"[..], b"text/htmlx", b"", b"\xFF\xFE"] {
            let headers = [Header::new("Content-Type", content_type)];
            assert_eq!(missing(&SecurityHeaders::new(), &headers).len(), 2);
        }
    }

    #[test]
    fn present_headers_are_recognized_in_any_case() {
        let headers = [
            Header::new("Content-Type", b"text/html"),
            Header::new("x-content-type-options", b"nosniff"),
            Header::new("STRICT-TRANSPORT-SECURITY", b"max-age=1"),
            Header::new("content-security-policy", b"default-src 'self'"),
        ];
        assert!(missing(&SecurityHeaders::new(), &headers).is_empty());
    }

    #[test]
    fn report_only_policy_does_not_count() {
        let headers = [
            Header::new("Content-Type", b"text/html"),
            Header::new("Content-Security-Policy-Report-Only", b"default-src 'self'"),
        ];
        let missing = missing(&SecurityHeaders::new(), &headers);
        assert!(missing.contains(&"Content-Security-Policy".to_owned()));
    }

    #[test]
    fn hsts_check_can_be_disabled() {
        let rule = SecurityHeaders::new().without_hsts();
        assert_eq!(missing(&rule, &[]), ["X-Content-Type-Options"]);
    }

    #[test]
    fn requests_are_ignored() {
        let mut findings = Findings::new();
        let message = HttpMessage::Request(HttpRequest::new("GET", "/", &[], b""));
        SecurityHeaders::new()
            .inspect(&message, &mut findings)
            .unwrap();
        assert!(findings.as_slice().is_empty());
    }
}
