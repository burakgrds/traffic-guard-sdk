use guard_core::{GuardError, Severity};

use crate::{Direction, GuardEvent, ReportHandler, mask::PathMasker};

/// Emits a `tracing` event for every finding.
///
/// Findings of [`Severity::High`] and above use the `WARN` level, others
/// `INFO`. An inspection that was not complete adds a `DEBUG` event. Secrets in
/// the path are masked and the query is left out.
///
/// This only emits events. Install a subscriber in your application to see them.
///
/// ```
/// use guard_core::{GuardEngine, GuardError};
/// use guard_http::{GuardLayer, TracingHandler};
///
/// # fn main() -> Result<(), GuardError> {
/// let engine = GuardEngine::builder().with_default_rules().build()?;
/// let layer = GuardLayer::new(engine, TracingHandler::new()?);
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct TracingHandler {
    masker: PathMasker,
}

impl TracingHandler {
    /// Creates the handler.
    ///
    /// # Errors
    ///
    /// Returns [`GuardError::Rule`] if the patterns used for masking cannot be
    /// compiled.
    pub fn new() -> Result<Self, GuardError> {
        let masker = PathMasker::new()?;
        Ok(Self { masker })
    }
}

impl ReportHandler for TracingHandler {
    fn handle(&self, event: GuardEvent) {
        let is_complete = event.is_complete();
        if is_complete && event.report.findings().is_empty() {
            return;
        }
        let method = event.method.as_str();
        let path = self.masker.mask(&event);
        let status = match event.direction {
            Direction::Request => None,
            Direction::Response { status } => Some(status.as_u16()),
        };

        for finding in event.report.findings() {
            macro_rules! emit {
                ($level:ident) => {
                    tracing::$level!(
                        method,
                        path,
                        status,
                        rule_id = finding.rule_id.as_str(),
                        severity = ?finding.severity,
                        kind = ?finding.kind,
                        location = ?finding.location,
                        label = finding.label.as_deref(),
                        evidence = finding.evidence.as_ref().map(|evidence| evidence.as_str()),
                        "security finding"
                    )
                };
            }
            if finding.severity >= Severity::High {
                emit!(warn);
            } else {
                emit!(info);
            }
        }
        if !is_complete {
            tracing::debug!(
                method,
                path,
                status,
                coverage = ?event.coverage,
                failed_rules = event.report.errors().len(),
                "inspection was not complete"
            );
        }
    }
}
