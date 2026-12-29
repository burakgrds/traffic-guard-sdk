use crate::{BodyScanner, Findings, GuardError, HttpMessage, RuleId};

/// A security check that can be run against any message.
///
/// Rules are shared between threads, so they must be `Send + Sync` and take
/// `&self`. See the [crate documentation](crate) for a complete example.
///
/// The trait can be used as `Box<dyn Rule>`:
///
/// ```
/// use guard_core::{Findings, GuardError, HttpMessage, HttpRequest, Rule, RuleId};
///
/// struct AlwaysClean(RuleId);
///
/// impl Rule for AlwaysClean {
///     fn id(&self) -> &RuleId {
///         &self.0
///     }
///
///     fn inspect(&self, _: &HttpMessage<'_>, _: &mut Findings) -> Result<(), GuardError> {
///         Ok(())
///     }
/// }
///
/// # fn main() -> Result<(), GuardError> {
/// let rules: Vec<Box<dyn Rule>> =
///     vec![Box::new(AlwaysClean(RuleId::from_static("example.clean")))];
/// let message = HttpMessage::Request(HttpRequest::new("GET", "/", &[], b""));
/// let mut findings = Findings::new();
///
/// for rule in &rules {
///     rule.inspect(&message, &mut findings)?;
/// }
/// assert!(findings.as_slice().is_empty());
/// # Ok(())
/// # }
/// ```
pub trait Rule: Send + Sync {
    /// Returns the stable identifier of this rule.
    fn id(&self) -> &RuleId;

    /// Inspects `message` and reports every problem to `findings`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardError`] if the inspection could not be completed.
    /// Findings pushed before the failure are kept.
    fn inspect(&self, message: &HttpMessage<'_>, findings: &mut Findings)
    -> Result<(), GuardError>;

    /// Returns the scanner that inspects the body on behalf of this rule, if
    /// there is one.
    ///
    /// By default there is none, and [`inspect`](Self::inspect) receives the
    /// whole message. If there is one, [`GuardEngine`](crate::GuardEngine) calls
    /// `inspect` with an empty body and gives the body to the scanner. The
    /// findings of both carry the identifier of this rule.
    ///
    /// Without a scanner, a rule never sees the body of a stream; see
    /// [`needs_body`](Self::needs_body).
    ///
    /// `inspect` should still handle the body, for callers that use the rule
    /// without an engine.
    fn body_scanner(&self) -> Option<&dyn BodyScanner> {
        None
    }

    /// Returns whether [`inspect`](Self::inspect) looks at the body.
    ///
    /// The default is `true`. A [`StreamInspector`](crate::StreamInspector)
    /// cannot show the body to such a rule unless it has a
    /// [`body_scanner`](Self::body_scanner), and marks the report as incomplete.
    /// Return `false` if the URL and the headers are all the rule needs.
    fn needs_body(&self) -> bool {
        true
    }
}
