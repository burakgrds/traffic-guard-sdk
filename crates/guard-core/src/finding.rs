use std::{borrow::Cow, fmt, ops::Range};

use crate::Redacted;

/// Stable identifier of a rule, such as `example.no-sniff`.
///
/// ```
/// use guard_core::RuleId;
///
/// const BUILT_IN: RuleId = RuleId::from_static("example.no-sniff");
/// let from_config = RuleId::new(format!("tenant-{}.no-sniff", 7));
///
/// assert_eq!(BUILT_IN.as_str(), "example.no-sniff");
/// assert_eq!(from_config.to_string(), "tenant-7.no-sniff");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RuleId(Cow<'static, str>);

impl RuleId {
    /// Creates an identifier from a literal without allocating.
    #[must_use]
    pub const fn from_static(id: &'static str) -> Self {
        Self(Cow::Borrowed(id))
    }

    /// Creates an identifier from text built at run time.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(Cow::Owned(id.into()))
    }

    /// Returns the identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How serious a finding is, ordered from least to most serious.
///
/// ```
/// use guard_core::Severity;
///
/// assert!(Severity::Critical > Severity::High);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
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
///
/// ```
/// use guard_core::FindingKind;
///
/// let kind = FindingKind::Custom("internal-hostname".into());
/// assert_ne!(kind, FindingKind::SecretLeak);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// A credential, token or key is exposed.
    SecretLeak,
    /// An expected security header is absent.
    MissingHeader,
    /// A kind defined by a custom rule. Do not put secrets in the text.
    Custom(Cow<'static, str>),
}

/// Where in the message the problem is.
///
/// Spans are byte offsets, so callers that still hold the message can look up
/// the original bytes themselves.
///
/// ```
/// use guard_core::Location;
///
/// let body = b"key=abc";
/// let location = Location::Body { span: 4..7 };
///
/// if let Location::Body { span } = location {
///     assert_eq!(body.get(span), Some(&b"abc"[..]));
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Location {
    /// Part of the request target.
    Url {
        /// Byte range within the target.
        span: Range<usize>,
    },
    /// A header that is present, or one that should be.
    Header {
        /// Header name.
        name: String,
    },
    /// Part of the body.
    Body {
        /// Byte range within the body.
        span: Range<usize>,
    },
}

/// A security problem found in a message.
///
/// It owns all its data, so it can outlive the message and move to another
/// thread.
///
/// ```
/// use guard_core::{FindingKind, Location, Redacted, RuleId, SecurityFinding, Severity};
///
/// let finding = SecurityFinding::new(
///     RuleId::from_static("example.api-key"),
///     FindingKind::SecretLeak,
///     Severity::High,
///     Location::Body { span: 0..20 },
/// )
/// .with_label("aws-access-key")
/// .with_evidence(Redacted::new(b"AKIAIOSFODNN7EXAMPLE"));
///
/// assert!(!format!("{finding:?}").contains("AKIAIOSFODNN7EXAMPLE"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecurityFinding {
    /// The rule that reported the problem.
    pub rule_id: RuleId,
    /// What kind of problem it is.
    pub kind: FindingKind,
    /// How serious it is.
    pub severity: Severity,
    /// Where it is.
    pub location: Location,
    /// What exactly was found, such as `aws-access-key`, if the rule says so.
    pub label: Option<Cow<'static, str>>,
    /// Masked excerpt of the offending bytes, if there are any.
    pub evidence: Option<Redacted>,
}

impl SecurityFinding {
    /// Creates a finding without a label or evidence.
    #[must_use]
    pub const fn new(
        rule_id: RuleId,
        kind: FindingKind,
        severity: Severity,
        location: Location,
    ) -> Self {
        Self {
            rule_id,
            kind,
            severity,
            location,
            label: None,
            evidence: None,
        }
    }

    /// Names what exactly was found. Do not put secrets in the text.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<Cow<'static, str>>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Attaches masked evidence.
    #[must_use]
    pub fn with_evidence(mut self, evidence: Redacted) -> Self {
        self.evidence = Some(evidence);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_ordered() {
        let mut severities = [
            Severity::High,
            Severity::Info,
            Severity::Critical,
            Severity::Low,
            Severity::Medium,
        ];
        severities.sort();

        assert_eq!(
            severities,
            [
                Severity::Info,
                Severity::Low,
                Severity::Medium,
                Severity::High,
                Severity::Critical,
            ]
        );
    }

    #[test]
    fn static_and_owned_rule_ids_are_equal() {
        assert_eq!(RuleId::from_static("a.b"), RuleId::new("a.b"));
    }
}
