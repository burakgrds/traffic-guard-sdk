//! Runtime-agnostic core of `traffic-guard-sdk`.
//!
//! This crate defines the contract between callers and security rules. It
//! performs no I/O, starts no logger and depends on no async runtime.
//!
//! - **Input:** [`HttpMessage`] borrows the caller's buffers, so inspecting a
//!   message never copies its body.
//! - **Output:** [`SecurityFinding`] owns its data and carries only
//!   [`Redacted`] evidence, so it can outlive the message and be logged.
//! - **Extension:** implement [`Rule`] to add your own checks, or
//!   [`BodyScanner`] if they need only the body.
//!
//! A finding is not an error: a rule that detects a problem still returns
//! `Ok(())`. [`GuardError`] means that the engine could not be built or that a
//! rule itself failed.
//!
//! [`GuardEngine`] runs a set of rules over each message. [`SecretLeaks`] and
//! [`SecurityHeaders`] are built in. [`StreamInspector`] does the same for a body
//! that arrives in chunks.
//!
//! # Example
//!
//! ```
//! use guard_core::{GuardEngine, GuardError, Header, HttpMessage, HttpResponse};
//!
//! # fn main() -> Result<(), GuardError> {
//! let engine = GuardEngine::builder().with_default_rules().build()?;
//!
//! let headers = [
//!     Header::new("Content-Type", b"application/json"),
//!     Header::new("X-Content-Type-Options", b"nosniff"),
//!     Header::new("Strict-Transport-Security", b"max-age=31536000"),
//! ];
//! let body = br#"{"key": "AKIAIOSFODNN7EXAMPLE"}"#;
//! let message = HttpMessage::Response(HttpResponse::new(200, &headers, body));
//!
//! let report = engine.inspect(&message);
//! for finding in report.findings() {
//!     println!("{:?} at {:?}", finding.kind, finding.location);
//! }
//! assert_eq!(report.findings().len(), 1);
//! # Ok(())
//! # }
//! ```
//!
//! # Writing a rule
//!
//! ```
//! use guard_core::{
//!     FindingKind, Findings, GuardError, Header, HttpMessage, HttpResponse, Location, Rule,
//!     RuleId, SecurityFinding, Severity,
//! };
//!
//! struct NoSniff {
//!     id: RuleId,
//! }
//!
//! impl Rule for NoSniff {
//!     fn id(&self) -> &RuleId {
//!         &self.id
//!     }
//!
//!     fn inspect(
//!         &self,
//!         message: &HttpMessage<'_>,
//!         findings: &mut Findings,
//!     ) -> Result<(), GuardError> {
//!         const NAME: &str = "X-Content-Type-Options";
//!
//!         let HttpMessage::Response(response) = message else {
//!             return Ok(());
//!         };
//!         if !response.headers.iter().any(|header| header.is_named(NAME)) {
//!             findings.push(SecurityFinding::new(
//!                 self.id.clone(),
//!                 FindingKind::MissingHeader,
//!                 Severity::Low,
//!                 Location::Header { name: NAME.to_owned() },
//!             ));
//!         }
//!         Ok(())
//!     }
//! }
//!
//! # fn main() -> Result<(), GuardError> {
//! let headers = [Header::new("Content-Type", b"text/html")];
//! let message = HttpMessage::Response(HttpResponse::new(200, &headers, b"<html></html>"));
//!
//! let rule = NoSniff { id: RuleId::from_static("example.no-sniff") };
//! let mut findings = Findings::new();
//! rule.inspect(&message, &mut findings)?;
//!
//! assert_eq!(findings.as_slice().len(), 1);
//! # Ok(())
//! # }
//! ```
//!
//! # Feature flags
//!
//! - `serde` (off by default): implements `serde::Serialize` for
//!   [`SecurityFinding`], [`InspectionReport`] and the types inside a finding.
//!   There is no `Deserialize`, because it would allow unmasked text to enter
//!   [`Redacted`].

mod body_scanner;
mod engine;
mod error;
mod finding;
mod findings;
mod message;
mod prefilter;
mod redacted;
mod report;
mod rule;
mod rules;
#[cfg(feature = "serde")]
mod serialize;
mod stream;

pub use body_scanner::{BodyFindingDraft, BodyFindingSink, BodyScanner, OverlapRequirement};
pub use engine::{GuardEngine, GuardEngineBuilder, Masking};
pub use error::GuardError;
pub use finding::{FindingKind, Location, RuleId, SecurityFinding, Severity};
pub use findings::Findings;
pub use message::{Header, HttpMessage, HttpRequest, HttpResponse};
pub use redacted::Redacted;
pub use report::InspectionReport;
pub use rule::Rule;
pub use rules::{SecretLeaks, SecurityHeaders};
pub use stream::StreamInspector;

// Compiles and runs the examples in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
