use std::{collections::HashSet, fmt, sync::Arc};

use crate::{
    BodyFindingSink, BodyScanner, Findings, GuardError, HttpMessage, InspectionReport,
    OverlapRequirement, Rule, RuleId, SecretLeaks, SecurityHeaders, StreamInspector,
    body_scanner::WindowFrame, prefilter::PrefilterIndex, stream::EngineRef,
};

const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_FINDINGS: usize = 1_000;
/// Long enough for large tokens and for most source maps embedded in scripts,
/// which look like the start of a token.
const DEFAULT_MAX_OVERLAP_BYTES: usize = 64 * 1024;
/// With less, even the words that secrets are recognized by can be cut apart.
const MIN_UNBOUNDED_OVERLAP_BYTES: usize = 64;
const DEFAULT_MAX_STREAM_BYTES: usize = 16 * 1024 * 1024;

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

/// Something an engine runs, in the order added.
pub(crate) enum Check {
    Rule(Box<dyn Rule>),
    Scanner(Box<dyn BodyScanner>),
}

impl Check {
    pub(crate) fn id(&self) -> &RuleId {
        match self {
            Self::Rule(rule) => rule.id(),
            Self::Scanner(scanner) => scanner.id(),
        }
    }

    pub(crate) fn body_scanner(&self) -> Option<&dyn BodyScanner> {
        match self {
            Self::Rule(rule) => rule.body_scanner(),
            Self::Scanner(scanner) => Some(&**scanner),
        }
    }
}

/// Runs a fixed set of rules and body scanners over HTTP messages.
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
    pub(crate) checks: Vec<Check>,
    /// Tells which of `checks` have to scan a body.
    pub(crate) prefilter: PrefilterIndex,
    max_body_bytes: usize,
    pub(crate) max_findings: usize,
    max_overlap_bytes: usize,
    pub(crate) max_stream_bytes: usize,
    /// How many bytes consecutive windows of a stream share: what the scanners
    /// need, or `max_overlap_bytes` if one of them is unbounded.
    pub(crate) overlap: usize,
    masking: Masking,
}

impl GuardEngine {
    /// Starts configuring an engine. It has no rules until you add some.
    pub fn builder() -> GuardEngineBuilder {
        GuardEngineBuilder {
            default_rules: false,
            checks: Vec::new(),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_findings: DEFAULT_MAX_FINDINGS,
            max_overlap_bytes: DEFAULT_MAX_OVERLAP_BYTES,
            max_stream_bytes: DEFAULT_MAX_STREAM_BYTES,
            masking: Masking::default(),
        }
    }

    /// Runs every rule and body scanner over `message`.
    ///
    /// A failing one does not stop the others; its error is listed in
    /// [`InspectionReport::errors`].
    pub fn inspect(&self, message: &HttpMessage<'_>) -> InspectionReport {
        let truncated_body = message
            .body()
            .get(..self.max_body_bytes)
            .filter(|kept| kept.len() < message.body().len());
        let message = truncated_body.map_or(*message, |kept| message.with_body(kept));

        let mut findings = Findings::with_limit(self.max_findings);
        let mut errors = Vec::new();
        let body = message.body();
        let selected = self.prefilter.select(body);
        for (check, is_selected) in self.checks.iter().zip(selected) {
            let scanner = check.body_scanner();
            if let Check::Rule(rule) = check {
                let message = match scanner {
                    Some(_) => message.with_body(&[]),
                    None => message,
                };
                if let Err(error) = rule.inspect(&message, &mut findings) {
                    errors.push(error);
                }
            }
            if let Some(scanner) = scanner.filter(|_| is_selected) {
                let frame = WindowFrame::separate(0);
                let outcome = scan(check.id(), scanner, body, frame, true, &mut findings);
                errors.extend(outcome.errors);
            }
        }
        self.report(findings, errors, truncated_body.is_some())
    }

    /// Starts inspecting a message whose body arrives in chunks.
    ///
    /// The URL and headers of `message` are inspected right away. Its body
    /// should be empty; otherwise it counts as the first chunk.
    ///
    /// See [`StreamInspector`] for an example and for what to know about long
    /// matches and about rules that need the whole body.
    pub fn inspect_stream(&self, message: &HttpMessage<'_>) -> StreamInspector<'_> {
        StreamInspector::new(EngineRef::Borrowed(self), message)
    }

    /// Like [`inspect_stream`](Self::inspect_stream), but the stream keeps the
    /// engine alive instead of borrowing it.
    ///
    /// Use it to store the stream in a struct or to move it to another task or
    /// thread. The stream ends with this engine, even if the application has
    /// switched to another one by then.
    ///
    /// ```
    /// use std::sync::Arc;
    /// use guard_core::{GuardEngine, GuardError, HttpMessage, HttpRequest, StreamInspector};
    ///
    /// struct Upload {
    ///     stream: StreamInspector<'static>,
    /// }
    ///
    /// # fn main() -> Result<(), GuardError> {
    /// let engine = Arc::new(GuardEngine::builder().with_default_rules().build()?);
    /// let head = HttpMessage::Request(HttpRequest::new("POST", "/", &[], b""));
    /// let mut upload = Upload {
    ///     stream: engine.inspect_stream_shared(&head),
    /// };
    /// drop(engine);
    ///
    /// upload.stream.feed(b"AKIAIOSFODNN7EXAMPLE");
    /// assert_eq!(upload.stream.finish().findings().len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn inspect_stream_shared(
        self: &Arc<Self>,
        message: &HttpMessage<'_>,
    ) -> StreamInspector<'static> {
        StreamInspector::new(EngineRef::Shared(Arc::clone(self)), message)
    }

    /// Applies the masking and creates the report.
    pub(crate) fn report(
        &self,
        mut findings: Findings,
        errors: Vec<GuardError>,
        body_truncated: bool,
    ) -> InspectionReport {
        match self.masking {
            Masking::Prefix => {}
            Masking::Full => findings.hide_evidence_prefixes(),
        }
        InspectionReport {
            findings,
            errors,
            body_truncated,
        }
    }
}

/// What happened during a scan, apart from the findings.
pub(crate) struct ScanOutcome {
    pub(crate) errors: Vec<GuardError>,
    pub(crate) is_overlong: bool,
    /// Where the next window has to start deciding, relative to this one.
    pub(crate) undecided: usize,
}

/// Runs `scanner` over `window` and reports its findings as those of `id`.
pub(crate) fn scan(
    id: &RuleId,
    scanner: &dyn BodyScanner,
    window: &[u8],
    frame: WindowFrame,
    is_overlap_enough: bool,
    findings: &mut Findings,
) -> ScanOutcome {
    let mut errors = Vec::new();
    let mut sink = BodyFindingSink::framed(id, window, findings, frame, is_overlap_enough);
    let result = scanner.scan_window(window, &mut sink);
    if sink.has_invalid_span() {
        errors.push(GuardError::Rule {
            rule_id: id.clone(),
            source: "the scanner reported an invalid span".into(),
        });
    }
    if let Err(error) = result {
        errors.push(error);
    }
    ScanOutcome {
        errors,
        is_overlong: sink.is_overlong(),
        undecided: sink.undecided(),
    }
}

impl fmt::Debug for GuardEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rules: Vec<&RuleId> = self.checks.iter().map(Check::id).collect();
        f.debug_struct("GuardEngine")
            .field("rules", &rules)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_findings", &self.max_findings)
            .field("max_overlap_bytes", &self.max_overlap_bytes)
            .field("max_stream_bytes", &self.max_stream_bytes)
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
    checks: Vec<Check>,
    max_body_bytes: usize,
    max_findings: usize,
    max_overlap_bytes: usize,
    max_stream_bytes: usize,
    masking: Masking,
}

impl GuardEngineBuilder {
    /// Adds a rule. Rules run in the order added.
    pub fn rule(mut self, rule: impl Rule + 'static) -> Self {
        self.checks.push(Check::Rule(Box::new(rule)));
        self
    }

    /// Adds a check that needs only the body. It runs in the order added,
    /// together with the rules.
    ///
    /// ```
    /// use guard_core::{
    ///     BodyFindingDraft, BodyFindingSink, BodyScanner, FindingKind, GuardEngine, GuardError,
    ///     HttpMessage, HttpRequest, OverlapRequirement, RuleId, Severity,
    /// };
    ///
    /// struct InternalHost(RuleId);
    ///
    /// impl BodyScanner for InternalHost {
    ///     fn id(&self) -> &RuleId {
    ///         &self.0
    ///     }
    ///
    ///     fn overlap_requirement(&self) -> OverlapRequirement {
    ///         OverlapRequirement::MaxBytes(10)
    ///     }
    ///
    ///     fn prefilter_literals(&self) -> &'static [&'static [u8]] {
    ///         &[b".corp.test"]
    ///     }
    ///
    ///     fn scan_window(
    ///         &self,
    ///         window: &[u8],
    ///         sink: &mut BodyFindingSink<'_>,
    ///     ) -> Result<(), GuardError> {
    ///         for (start, bytes) in window.windows(10).enumerate() {
    ///             if bytes.eq_ignore_ascii_case(b".corp.test") {
    ///                 let kind = FindingKind::Custom("internal-hostname".into());
    ///                 sink.record(start..start + 10, BodyFindingDraft::new(kind, Severity::Low));
    ///             }
    ///         }
    ///         Ok(())
    ///     }
    /// }
    ///
    /// # fn main() -> Result<(), GuardError> {
    /// let engine = GuardEngine::builder()
    ///     .with_default_rules()
    ///     .body_scanner(InternalHost(RuleId::from_static("example.internal-host")))
    ///     .build()?;
    /// let request = HttpRequest::new("POST", "/", &[], b"db.corp.test");
    ///
    /// assert_eq!(engine.inspect(&HttpMessage::Request(request)).findings().len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn body_scanner(mut self, scanner: impl BodyScanner + 'static) -> Self {
        self.checks.push(Check::Scanner(Box::new(scanner)));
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

    /// Sets how many bytes at most are carried over from one chunk of a stream
    /// to the next. The default is 64 KiB.
    ///
    /// A match longer than this can be missed when it crosses two chunks; see
    /// [`StreamInspector`]. A stream stores up to twice as many bytes.
    ///
    /// The limit must be at least what every scanner asks for with
    /// [`OverlapRequirement::MaxBytes`], and at least 64 if one is
    /// [`OverlapRequirement::Unbounded`], as [`SecretLeaks`] is. Otherwise
    /// [`build`](Self::build) fails. Beyond that, the setting has no effect on
    /// [`GuardEngine::inspect`], which sees the whole body at once.
    pub fn max_overlap_bytes(mut self, limit: usize) -> Self {
        self.max_overlap_bytes = limit;
        self
    }

    /// Sets how many bytes of a streamed body are inspected. The default is
    /// 16 MiB.
    ///
    /// The setting has no effect on [`GuardEngine::inspect`]; use
    /// [`max_body_bytes`](Self::max_body_bytes) for that.
    pub fn max_stream_bytes(mut self, limit: usize) -> Self {
        self.max_stream_bytes = limit;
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
    /// Returns [`GuardError::NoRules`] if no rule or body scanner was added,
    /// [`GuardError::DuplicateRule`] if two of them have the same identifier,
    /// [`GuardError::OverlapTooSmall`] if
    /// [`max_overlap_bytes`](Self::max_overlap_bytes) is too small for one, and
    /// [`GuardError::Rule`] if a built-in rule could not be created.
    pub fn build(self) -> Result<GuardEngine, GuardError> {
        let mut checks = Vec::new();
        if self.default_rules {
            // Headers go first: they report little, so a body full of secrets
            // cannot use up the findings limit before they run.
            checks.push(Check::Rule(Box::new(SecurityHeaders::new())));
            checks.push(Check::Rule(Box::new(SecretLeaks::new()?)));
        }
        checks.extend(self.checks);

        if checks.is_empty() {
            return Err(GuardError::NoRules);
        }
        let mut seen = HashSet::new();
        if let Some(repeated) = checks.iter().find(|check| !seen.insert(check.id())) {
            return Err(GuardError::DuplicateRule {
                rule_id: repeated.id().clone(),
            });
        }

        let prefilter = PrefilterIndex::new(checks.iter().map(|check| {
            check
                .body_scanner()
                .map_or(&[][..], |scanner| scanner.prefilter_literals())
        }));
        let limit = self.max_overlap_bytes;
        let mut overlap = 0;
        for check in &checks {
            let Some(scanner) = check.body_scanner() else {
                continue;
            };
            let (needed, used) = match scanner.overlap_requirement() {
                OverlapRequirement::None => (0, 0),
                OverlapRequirement::MaxBytes(needed) => (needed, needed),
                OverlapRequirement::Unbounded => (MIN_UNBOUNDED_OVERLAP_BYTES, limit),
            };
            if needed > limit {
                return Err(GuardError::OverlapTooSmall {
                    rule_id: check.id().clone(),
                    needed,
                    limit,
                });
            }
            overlap = overlap.max(used);
        }
        Ok(GuardEngine {
            overlap,
            checks,
            prefilter,
            max_body_bytes: self.max_body_bytes,
            max_findings: self.max_findings,
            max_overlap_bytes: self.max_overlap_bytes,
            max_stream_bytes: self.max_stream_bytes,
            masking: self.masking,
        })
    }
}

impl fmt::Debug for GuardEngineBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rules: Vec<&RuleId> = self.checks.iter().map(Check::id).collect();
        f.debug_struct("GuardEngineBuilder")
            .field("default_rules", &self.default_rules)
            .field("rules", &rules)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_findings", &self.max_findings)
            .field("max_overlap_bytes", &self.max_overlap_bytes)
            .field("max_stream_bytes", &self.max_stream_bytes)
            .field("masking", &self.masking)
            .finish()
    }
}
