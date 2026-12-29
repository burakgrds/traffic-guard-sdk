use crate::{Findings, GuardError, SecurityFinding};

/// The result of running every rule of an engine over one message.
///
/// An empty list of findings only means "clean" if
/// [`is_complete`](Self::is_complete) returns `true`.
///
/// ```
/// use guard_core::{GuardEngine, GuardError, HttpMessage, HttpRequest};
///
/// # fn main() -> Result<(), GuardError> {
/// let engine = GuardEngine::builder()
///     .with_default_rules()
///     .max_body_bytes(4)
///     .build()?;
/// let message = HttpMessage::Request(HttpRequest::new("POST", "/", &[], b"too long"));
///
/// let report = engine.inspect(&message);
/// assert!(report.findings().is_empty());
/// assert!(report.is_body_truncated());
/// assert!(!report.is_complete());
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
#[must_use]
pub struct InspectionReport {
    pub(crate) findings: Findings,
    pub(crate) errors: Vec<GuardError>,
    pub(crate) body_truncated: bool,
}

impl InspectionReport {
    /// Returns the problems found, grouped by rule in the order rules ran.
    #[must_use]
    pub fn findings(&self) -> &[SecurityFinding] {
        self.findings.as_slice()
    }

    /// Returns the failures of individual rules. The other rules still ran.
    #[must_use]
    pub fn errors(&self) -> &[GuardError] {
        &self.errors
    }

    /// Returns whether the body exceeded the limit, so that only its beginning
    /// was inspected.
    #[must_use]
    pub const fn is_body_truncated(&self) -> bool {
        self.body_truncated
    }

    /// Returns whether findings were dropped because there were too many.
    #[must_use]
    pub const fn is_findings_truncated(&self) -> bool {
        self.findings.is_truncated()
    }

    /// Returns whether the whole message was inspected by every rule and every
    /// finding was kept.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.errors.is_empty() && !self.body_truncated && !self.findings.is_truncated()
    }

    /// Consumes the report and returns the findings.
    #[must_use]
    pub fn into_findings(self) -> Vec<SecurityFinding> {
        self.findings.into_vec()
    }
}
