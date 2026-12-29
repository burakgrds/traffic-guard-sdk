use crate::{Findings, GuardError, HttpMessage, RuleId};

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
}
