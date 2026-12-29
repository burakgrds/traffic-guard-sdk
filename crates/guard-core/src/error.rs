use std::error::Error;

use crate::RuleId;

/// Why an engine could not be built or an inspection could not be completed.
///
/// Detecting a security problem is not an error; see
/// [`SecurityFinding`](crate::SecurityFinding).
///
/// ```
/// use std::error::Error;
/// use guard_core::{GuardError, RuleId};
///
/// let error = GuardError::Rule {
///     rule_id: RuleId::from_static("example.rule"),
///     source: "lookup table is missing".into(),
/// };
///
/// assert_eq!(error.to_string(), "rule `example.rule` failed");
/// assert_eq!(
///     error.source().map(ToString::to_string).as_deref(),
///     Some("lookup table is missing"),
/// );
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GuardError {
    /// The engine was built without any rules, so it would never report
    /// anything.
    #[error("the engine has no rules")]
    NoRules,
    /// Two rules share an identifier, so their findings could not be told
    /// apart.
    #[error("rule `{rule_id}` was added more than once")]
    DuplicateRule {
        /// The repeated identifier.
        rule_id: RuleId,
    },
    /// A body scanner needs a larger overlap than the engine allows, so a stream
    /// could miss its matches without notice.
    #[error("rule `{rule_id}` needs an overlap of {needed} bytes, but the maximum is {limit}")]
    OverlapTooSmall {
        /// The scanner, or the rule that it belongs to.
        rule_id: RuleId,
        /// The smallest overlap that the scanner works with.
        needed: usize,
        /// The value of
        /// [`max_overlap_bytes`](crate::GuardEngineBuilder::max_overlap_bytes).
        limit: usize,
    },
    /// A rule could not be created or could not finish its inspection.
    #[error("rule `{rule_id}` failed")]
    Rule {
        /// The rule that failed.
        rule_id: RuleId,
        /// The underlying cause. Rules must keep secrets out of it, because
        /// error messages are often logged.
        source: Box<dyn Error + Send + Sync>,
    },
}
