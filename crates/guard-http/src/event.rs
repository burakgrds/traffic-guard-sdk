use std::{fmt, time::SystemTime};

use guard_core::InspectionReport;
use http::{Method, StatusCode, Uri};

/// Which half of an exchange was inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Direction {
    /// The request.
    Request,
    /// The response.
    Response {
        /// Its status code.
        status: StatusCode,
    },
}

/// How much of the body was inspected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BodyCoverage {
    /// All of it. Also used when there was no body.
    Complete,
    /// Only the beginning, because the body exceeded the limit.
    Truncated,
    /// Only what had been read when the body failed or was dropped. This also
    /// happens when a service does not read the request body.
    Interrupted,
    /// None of it, because it was compressed.
    Encoded,
}

/// The outcome of inspecting one request or response.
///
/// The `Debug` output shows the length of the URI, never its content, because
/// a URI can carry secrets. Mind this when logging [`uri`](Self::uri).
#[non_exhaustive]
pub struct GuardEvent {
    /// When the inspection took place.
    pub time: SystemTime,
    /// Whether this is about the request or the response.
    pub direction: Direction,
    /// Method of the request.
    pub method: Method,
    /// URI of the request, unmasked.
    pub uri: Uri,
    /// How much of the body the report covers.
    pub coverage: BodyCoverage,
    /// What the engine found.
    pub report: InspectionReport,
}

impl GuardEvent {
    /// Returns whether the whole message was inspected by every rule and every
    /// finding was kept.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.coverage == BodyCoverage::Complete && self.report.is_complete()
    }
}

impl fmt::Debug for GuardEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardEvent")
            .field("time", &self.time)
            .field("direction", &self.direction)
            .field("method", &self.method)
            .field("uri_len", &self.uri.to_string().len())
            .field("coverage", &self.coverage)
            .field("report", &self.report)
            .finish()
    }
}

/// Receives the outcome of every inspection.
///
/// Closures that take a [`GuardEvent`] implement it. It runs on the task that
/// serves the traffic, so it should return quickly and must not block.
///
/// ```
/// use std::sync::atomic::{AtomicUsize, Ordering};
/// use guard_http::{GuardEvent, ReportHandler};
///
/// #[derive(Default)]
/// struct Counter {
///     findings: AtomicUsize,
/// }
///
/// impl ReportHandler for Counter {
///     fn handle(&self, event: GuardEvent) {
///         let count = event.report.findings().len();
///         self.findings.fetch_add(count, Ordering::Relaxed);
///     }
/// }
/// ```
pub trait ReportHandler: Send + Sync {
    /// Handles one event.
    fn handle(&self, event: GuardEvent);
}

impl<F> ReportHandler for F
where
    F: Fn(GuardEvent) + Send + Sync,
{
    fn handle(&self, event: GuardEvent) {
        self(event);
    }
}
