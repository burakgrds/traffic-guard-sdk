use std::{collections::HashSet, fmt};

use crate::{
    Findings, GuardError, HttpMessage, InspectionReport, Rule, RuleId, SecretLeaks, SecurityHeaders,
};

const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_FINDINGS: usize = 1_000;

/// How much of a detected secret may appear in evidence.
///
/// The engine applies this to the findings of every rule, custom ones
/// included.
///
/// ```
/// use guard_core::Masking;
///
/// assert_eq!(Masking::default(), Masking::Prefix);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Masking {
    /// Long secrets keep a short prefix: `AKIA…[20 bytes]`.
    #[default]
    Prefix,
    /// Only the length is shown: `…[20 bytes]`.
    Full,
}

/// Runs a fixed set of rules over HTTP messages.
///
/// An engine is immutable and `Send + Sync`, so one instance can serve many
/// threads.
///
/// ```
/// use guard_core::{GuardEngine, GuardError, HttpMessage, HttpRequest};
///
/// # fn main() -> Result<(), GuardError> {
/// let engine = GuardEngine::builder().with_default_rules().build()?;
/// let request = HttpRequest::new("GET", "/?key=AKIAIOSFODNN7EXAMPLE", &[], b"");
///
/// let report = engine.inspect(&HttpMessage::Request(request));
/// assert_eq!(report.findings().len(), 1);
/// # Ok(())
/// # }
/// ```
pub struct GuardEngine {
    rules: Vec<Box<dyn Rule>>,
    max_body_bytes: usize,
    max_findings: usize,
    masking: Masking,
}

impl GuardEngine {
    /// Starts configuring an engine. It has no rules until you add some.
    pub fn builder() -> GuardEngineBuilder {
        GuardEngineBuilder {
            default_rules: false,
            rules: Vec::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_findings: DEFAULT_MAX_FINDINGS,
            masking: Masking::default(),
        }
    }

    /// Runs every rule over `message`.
    ///
    /// A failing rule does not stop the others; its error is listed in
    /// [`InspectionReport::errors`].
    pub fn inspect(&self, message: &HttpMessage<'_>) -> InspectionReport {
        let truncated_body = message
            .body()
            .get(..self.max_body_bytes)
            .filter(|kept| kept.len() < message.body().len());
        let message = truncated_body.map_or(*message, |kept| message.with_body(kept));

        let mut findings = Findings::with_limit(self.max_findings);
        let mut errors = Vec::new();
        for rule in &self.rules {
            if let Err(error) = rule.inspect(&message, &mut findings) {
                errors.push(error);
            }
        }
        match self.masking {
            Masking::Prefix => {}
            Masking::Full => findings.hide_evidence_prefixes(),
        }

        InspectionReport {
            findings,
            errors,
            body_truncated: truncated_body.is_some(),
        }
    }
}

impl fmt::Debug for GuardEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rules: Vec<&RuleId> = self.rules.iter().map(|rule| rule.id()).collect();
        f.debug_struct("GuardEngine")
            .field("rules", &rules)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_findings", &self.max_findings)
            .field("masking", &self.masking)
            .finish()
    }
}

/// Configures a [`GuardEngine`].
///
/// ```
/// use guard_core::{GuardEngine, GuardError, Masking, SecretLeaks, SecurityHeaders};
///
/// # fn main() -> Result<(), GuardError> {
/// let engine = GuardEngine::builder()
///     .rule(SecretLeaks::new()?)
///     .rule(SecurityHeaders::new().without_hsts())
///     .max_body_bytes(64 * 1024)
///     .max_findings(100)
///     .masking(Masking::Full)
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[must_use]
pub struct GuardEngineBuilder {
    default_rules: bool,
    rules: Vec<Box<dyn Rule>>,
    max_body_bytes: usize,
    max_findings: usize,
    masking: Masking,
}

impl GuardEngineBuilder {
    /// Adds a rule. Rules run in the order added.
    pub fn rule(mut self, rule: impl Rule + 'static) -> Self {
        self.rules.push(Box::new(rule));
        self
    }

    /// Adds every built-in rule with its default settings.
    ///
    /// They run before rules added with [`rule`](Self::rule). To change the
    /// settings of a built-in rule, add the built-in rules one by one instead.
    pub fn with_default_rules(mut self) -> Self {
        self.default_rules = true;
        self
    }

    /// Sets how many bytes of a body are inspected. The default is 1 MiB.
    ///
    /// Only the body is limited. Limit the size of the URL and headers where
    /// you parse them.
    pub fn max_body_bytes(mut self, limit: usize) -> Self {
        self.max_body_bytes = limit;
        self
    }

    /// Sets how many findings one report can hold. The default is 1,000.
    pub fn max_findings(mut self, limit: usize) -> Self {
        self.max_findings = limit;
        self
    }

    /// Sets how much of a secret may appear in evidence.
    pub fn masking(mut self, masking: Masking) -> Self {
        self.masking = masking;
        self
    }

    /// Builds the engine.
    ///
    /// # Errors
    ///
    /// Returns [`GuardError::NoRules`] if no rule was added,
    /// [`GuardError::DuplicateRule`] if two rules have the same identifier, and
    /// [`GuardError::Rule`] if a built-in rule could not be created.
    pub fn build(self) -> Result<GuardEngine, GuardError> {
        let mut rules: Vec<Box<dyn Rule>> = Vec::new();
        if self.default_rules {
            // Headers go first: they report little, so a body full of secrets
            // cannot use up the findings limit before they run.
            rules.push(Box::new(SecurityHeaders::new()));
            rules.push(Box::new(SecretLeaks::new()?));
        }
        rules.extend(self.rules);

        if rules.is_empty() {
            return Err(GuardError::NoRules);
        }
        let mut seen = HashSet::new();
        if let Some(repeated) = rules.iter().find(|rule| !seen.insert(rule.id())) {
            return Err(GuardError::DuplicateRule {
                rule_id: repeated.id().clone(),
            });
        }

        Ok(GuardEngine {
            rules,
            max_body_bytes: self.max_body_bytes,
            max_findings: self.max_findings,
            masking: self.masking,
        })
    }
}

impl fmt::Debug for GuardEngineBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rules: Vec<&RuleId> = self.rules.iter().map(|rule| rule.id()).collect();
        f.debug_struct("GuardEngineBuilder")
            .field("default_rules", &self.default_rules)
            .field("rules", &rules)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_findings", &self.max_findings)
            .field("masking", &self.masking)
            .finish()
    }
}
