//! The API exposed to Dart.

use std::ops::Range;

use flutter_rust_bridge::frb;
use guard_core::{HttpMessage, HttpRequest, HttpResponse, SecretLeaks, SecurityHeaders};

/// Why an engine could not be created.
#[frb(dart_code = "
  @override
  String toString() => 'GuardException: $message';
")]
#[derive(Debug)]
pub struct GuardException {
    /// Human-readable description.
    pub message: String,
}

impl From<guard_core::GuardError> for GuardException {
    fn from(error: guard_core::GuardError) -> Self {
        Self {
            message: error.to_string(),
        }
    }
}

/// How much of a detected secret may appear in evidence.
#[derive(Debug, Clone, Copy)]
pub enum Masking {
    /// Long secrets keep their first 4 bytes: `AKIA…[20 bytes]`.
    Prefix,
    /// Only the length is shown: `…[20 bytes]`.
    Full,
}

/// How serious a finding is, from least to most serious.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Worth knowing, no action needed.
    Info,
    /// Minor weakness.
    Low,
    /// Should be fixed.
    Medium,
    /// Should be fixed soon.
    High,
    /// Needs immediate action.
    Critical,
}

/// What kind of problem was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    /// A credential, token or key is exposed.
    SecretLeak,
    /// An expected security header is absent.
    MissingHeader,
    /// A kind that these bindings do not know yet.
    Other,
}

/// Which part of the message a location refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationKind {
    /// The request target.
    Url,
    /// A header.
    Header,
    /// The body.
    Body,
    /// A part that these bindings do not know yet.
    Other,
}

/// Where in the message the problem is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// Which part of the message this refers to.
    pub kind: LocationKind,
    /// First byte, for a URL or body.
    pub start: Option<u32>,
    /// Byte after the last one, for a URL or body.
    pub end: Option<u32>,
    /// Name of the header, for a header.
    pub header_name: Option<String>,
}

/// A security problem found in a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityFinding {
    /// The rule that reported the problem.
    pub rule_id: String,
    /// What kind of problem it is.
    pub kind: FindingKind,
    /// How serious it is.
    pub severity: Severity,
    /// Where it is.
    pub location: Location,
    /// What exactly was found, such as `aws-access-key`.
    pub label: Option<String>,
    /// Masked excerpt of the offending bytes.
    pub evidence: Option<String>,
}

/// The result of inspecting one message.
///
/// An empty list of findings only means "clean" if the report is complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionReport {
    /// The problems found.
    pub findings: Vec<SecurityFinding>,
    /// Messages of rules that failed.
    pub errors: Vec<String>,
    /// Whether the whole message was inspected and every finding was kept.
    pub is_complete: bool,
    /// Whether only the beginning of the body was inspected.
    pub is_body_truncated: bool,
    /// Whether findings were dropped because there were too many.
    pub is_findings_truncated: bool,
}

/// An HTTP header. The value is raw bytes because HTTP does not guarantee that
/// it is valid text.
pub struct Header {
    /// Header name.
    pub name: String,
    /// Raw header value.
    pub value: Vec<u8>,
}

impl Header {
    /// Creates a header whose value is text.
    #[frb(sync, positional)]
    #[must_use]
    pub fn text(name: String, value: String) -> Self {
        Self {
            name,
            value: value.into_bytes(),
        }
    }
}

/// Inspects HTTP messages with the built-in rules. Create it once and reuse it.
#[frb(opaque)]
pub struct GuardEngine {
    inner: guard_core::GuardEngine,
}

impl GuardEngine {
    /// Creates an engine.
    ///
    /// Turn off the HSTS check for traffic served over plain HTTP. List request
    /// headers that are meant to carry credentials as allowed; `Authorization`
    /// and `Cookie` always are.
    ///
    /// # Errors
    ///
    /// Fails if both rules, secret leaks and security headers, are turned off.
    #[frb(sync)]
    pub fn with_default_rules(
        #[frb(default = true)] secret_leaks: bool,
        #[frb(default = true)] security_headers: bool,
        #[frb(default = true)] check_hsts: bool,
        #[frb(default = "const []")] allowed_request_headers: Vec<String>,
        #[frb(default = 1048576)] max_body_bytes: u32,
        #[frb(default = 1000)] max_findings: u32,
        #[frb(default = "Masking.prefix")] masking: Masking,
    ) -> Result<Self, GuardException> {
        let mut builder = guard_core::GuardEngine::builder()
            .max_body_bytes(to_usize(max_body_bytes))
            .max_findings(to_usize(max_findings))
            .masking(match masking {
                Masking::Prefix => guard_core::Masking::Prefix,
                Masking::Full => guard_core::Masking::Full,
            });
        // Same order as the default rules of `guard_core`: a body full of
        // secrets must not use up the findings limit before headers are checked.
        if security_headers {
            let rule = SecurityHeaders::new();
            builder = builder.rule(if check_hsts {
                rule
            } else {
                rule.without_hsts()
            });
        }
        if secret_leaks {
            let rule = allowed_request_headers
                .into_iter()
                .fold(SecretLeaks::new()?, SecretLeaks::allow_request_header);
            builder = builder.rule(rule);
        }
        let inner = builder.build()?;
        Ok(Self { inner })
    }

    /// Inspects a request on a background thread.
    ///
    /// `target` is the path and query. URL locations are byte offsets into its
    /// UTF-8 form.
    #[must_use]
    pub fn inspect_request(
        &self,
        method: String,
        target: String,
        headers: Vec<Header>,
        body: Vec<u8>,
    ) -> InspectionReport {
        let headers = borrow(&headers);
        let request = HttpRequest::new(&method, &target, &headers, &body);
        self.inner.inspect(&HttpMessage::Request(request)).into()
    }

    /// Inspects a response on a background thread.
    #[must_use]
    pub fn inspect_response(
        &self,
        status: u16,
        headers: Vec<Header>,
        body: Vec<u8>,
    ) -> InspectionReport {
        let headers = borrow(&headers);
        let response = HttpResponse::new(status, &headers, &body);
        self.inner.inspect(&HttpMessage::Response(response)).into()
    }
}

fn borrow(headers: &[Header]) -> Vec<guard_core::Header<'_>> {
    headers
        .iter()
        .map(|header| guard_core::Header::new(&header.name, &header.value))
        .collect()
}

fn to_usize(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

impl From<guard_core::InspectionReport> for InspectionReport {
    fn from(report: guard_core::InspectionReport) -> Self {
        Self {
            errors: report.errors().iter().map(ToString::to_string).collect(),
            is_complete: report.is_complete(),
            is_body_truncated: report.is_body_truncated(),
            is_findings_truncated: report.is_findings_truncated(),
            findings: report.into_findings().into_iter().map(Into::into).collect(),
        }
    }
}

impl From<guard_core::SecurityFinding> for SecurityFinding {
    fn from(finding: guard_core::SecurityFinding) -> Self {
        Self {
            rule_id: finding.rule_id.to_string(),
            kind: match finding.kind {
                guard_core::FindingKind::SecretLeak => FindingKind::SecretLeak,
                guard_core::FindingKind::MissingHeader => FindingKind::MissingHeader,
                _ => FindingKind::Other,
            },
            severity: finding.severity.into(),
            location: finding.location.into(),
            label: finding.label.map(Into::into),
            evidence: finding.evidence.map(|evidence| evidence.to_string()),
        }
    }
}

impl From<guard_core::Severity> for Severity {
    fn from(severity: guard_core::Severity) -> Self {
        match severity {
            guard_core::Severity::Info => Self::Info,
            guard_core::Severity::Low => Self::Low,
            guard_core::Severity::Medium => Self::Medium,
            guard_core::Severity::High => Self::High,
            // A level added later must not look harmless.
            _ => Self::Critical,
        }
    }
}

impl From<guard_core::Location> for Location {
    fn from(location: guard_core::Location) -> Self {
        let span = |kind, span: Range<usize>| Self {
            kind,
            start: u32::try_from(span.start).ok(),
            end: u32::try_from(span.end).ok(),
            header_name: None,
        };
        let without_span = |kind, header_name| Self {
            kind,
            start: None,
            end: None,
            header_name,
        };
        match location {
            guard_core::Location::Url { span: bytes } => span(LocationKind::Url, bytes),
            guard_core::Location::Body { span: bytes } => span(LocationKind::Body, bytes),
            guard_core::Location::Header { name } => without_span(LocationKind::Header, Some(name)),
            _ => without_span(LocationKind::Other, None),
        }
    }
}
