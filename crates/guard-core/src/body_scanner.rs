use std::{borrow::Cow, fmt, ops::Range};

use crate::{
    FindingKind, Findings, GuardError, Location, Redacted, RuleId, SecurityFinding, Severity,
};

/// How many bytes a [`BodyScanner`] must see together to recognize one match.
///
/// When a body arrives in chunks, this decides how much of the previous chunk
/// is scanned again together with the next one.
///
/// ```
/// use guard_core::OverlapRequirement;
///
/// // `\bAKIA[A-Z0-9]{16}\b` matches 20 bytes and checks one byte before them.
/// let aws_key = OverlapRequirement::MaxBytes(21);
/// assert_ne!(aws_key, OverlapRequirement::Unbounded);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OverlapRequirement {
    /// Matches never need bytes from two chunks. The scanner gets every chunk
    /// exactly as it arrives.
    None,
    /// The length of the longest match, including its context and the
    /// neighbouring bytes that the pattern checks.
    ///
    /// Too small a value can cause missed secrets and false alarms at the
    /// boundary between chunks. An engine cannot be built if the value is larger
    /// than its maximum overlap.
    MaxBytes(usize),
    /// Matches have no upper limit. The engine uses its maximum overlap; see
    /// [`max_overlap_bytes`](crate::GuardEngineBuilder::max_overlap_bytes).
    ///
    /// The scanner must call [`BodyFindingSink::record_partial`] for a match
    /// that is not complete at the end of a window. Otherwise a match longer
    /// than the overlap is missed without notice.
    Unbounded,
}

/// What a [`BodyScanner`] says about a match.
///
/// It has no place for evidence: [`BodyFindingSink`] masks the matched bytes
/// itself, so a scanner cannot leak them by accident.
///
/// ```
/// use guard_core::{BodyFindingDraft, FindingKind, Severity};
///
/// let draft = BodyFindingDraft::new(FindingKind::SecretLeak, Severity::High)
///     .with_label("bearer-token");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct BodyFindingDraft {
    kind: FindingKind,
    severity: Severity,
    label: Option<Cow<'static, str>>,
    context: Option<Range<usize>>,
}

impl BodyFindingDraft {
    /// Creates a draft without a label or context.
    pub const fn new(kind: FindingKind, severity: Severity) -> Self {
        Self {
            kind,
            severity,
            label: None,
            context: None,
        }
    }

    /// Names what exactly was found. Do not put secrets in the text.
    pub fn with_label(mut self, label: impl Into<Cow<'static, str>>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Sets the range of the whole match, if it is wider than the reported
    /// span.
    ///
    /// In `Bearer abc123` only `abc123` is the secret, but it is recognized
    /// because of the word before it. The context covers both. Like the span,
    /// it is relative to the window, and it must contain the span.
    ///
    /// Always set it for such matches: it tells which bytes had to be seen
    /// together, which matters when a match crosses two chunks.
    pub fn with_context(mut self, context: Range<usize>) -> Self {
        self.context = Some(context);
        self
    }
}

/// Where a window lies in a stream. Everything but `base` is relative to the
/// window.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WindowFrame {
    /// Position of the window in the body.
    pub(crate) base: usize,
    /// Matches that end before this position were left to earlier windows.
    pub(crate) decided: usize,
    /// Where the next window starts, if there is one. Matches that touch the end
    /// of this window are left to the next, because they may go on there. So are
    /// those that overlap a partial match, because it may replace them.
    pub(crate) next_start: Option<usize>,
}

impl WindowFrame {
    /// A window that shares no bytes with others.
    pub(crate) const fn separate(base: usize) -> Self {
        Self {
            base,
            decided: 0,
            next_start: None,
        }
    }
}

/// Receives what one [`BodyScanner`] finds in one window.
///
/// It adds the rule identifier, the location and the masked evidence.
///
/// The engine creates sinks for you. Create one yourself to test a scanner:
///
/// ```
/// use guard_core::{
///     BodyFindingDraft, BodyFindingSink, FindingKind, Findings, Location, RuleId, Severity,
/// };
///
/// let id = RuleId::from_static("example.bearer");
/// let window = b"Bearer abcdef1234567890";
/// let mut findings = Findings::new();
///
/// let mut sink = BodyFindingSink::new(&id, window, &mut findings);
/// let draft = BodyFindingDraft::new(FindingKind::SecretLeak, Severity::High);
/// sink.record(7..23, draft.with_context(0..23));
/// assert!(!sink.has_invalid_span());
///
/// let finding = &findings.as_slice()[0];
/// assert_eq!(finding.location, Location::Body { span: 7..23 });
/// assert_eq!(
///     finding.evidence.as_ref().map(ToString::to_string).as_deref(),
///     Some("abcd…[16 bytes]"),
/// );
/// ```
pub struct BodyFindingSink<'a> {
    rule_id: &'a RuleId,
    window: &'a [u8],
    findings: &'a mut Findings,
    invalid_span: bool,
    frame: WindowFrame,
    /// Whether every match fits in the overlap, with the bytes next to it.
    is_overlap_enough: bool,
    overlong: bool,
    /// Matches that end here or later are left to the next window.
    undecided: usize,
    /// Just after the end of the last match that this window reported.
    reported: usize,
}

impl<'a> BodyFindingSink<'a> {
    /// Creates a sink that adds to `findings`.
    ///
    /// `window` must be the slice that is given to the scanner.
    #[must_use]
    pub fn new(rule_id: &'a RuleId, window: &'a [u8], findings: &'a mut Findings) -> Self {
        Self::framed(rule_id, window, findings, WindowFrame::separate(0), true)
    }

    /// Creates a sink for a window of a stream.
    pub(crate) const fn framed(
        rule_id: &'a RuleId,
        window: &'a [u8],
        findings: &'a mut Findings,
        frame: WindowFrame,
        is_overlap_enough: bool,
    ) -> Self {
        Self {
            rule_id,
            window,
            findings,
            invalid_span: false,
            frame,
            is_overlap_enough,
            overlong: false,
            undecided: window.len(),
            reported: 0,
        }
    }

    /// Reports the bytes at `span`, which is relative to the window.
    ///
    /// The finding is dropped if the limit has been reached, or if the span or
    /// context is invalid; see [`has_invalid_span`](Self::has_invalid_span).
    pub fn record(&mut self, span: Range<usize>, finding: BodyFindingDraft) {
        let context = finding.context.unwrap_or_else(|| span.clone());
        let is_context_valid = context.start <= span.start
            && span.end <= context.end
            && context.end <= self.window.len();
        let secret = self.window.get(span.clone()).filter(|_| is_context_valid);
        let Some(secret) = secret else {
            self.invalid_span = true;
            return;
        };
        if !self.belongs_to_this_window(&context) {
            return;
        }

        let mut full = SecurityFinding::new(
            self.rule_id.clone(),
            finding.kind,
            finding.severity,
            Location::Body {
                span: self.frame.base + span.start..self.frame.base + span.end,
            },
        )
        .with_evidence(Redacted::new(secret));
        full.label = finding.label;
        self.findings.push(full);
        self.reported = self.reported.max(context.end + 1);
    }

    /// Reports that a match may start at `start` and go on past the end of the
    /// window.
    ///
    /// Call it for matches that can be longer than the overlap between windows
    /// or that would replace shorter ones. The next window then decides about
    /// everything after `start`, except for what was recorded already, so call
    /// it before recording anything. If the next window does not reach back that
    /// far, the match can be missed, and the report is marked as incomplete.
    ///
    /// It has no effect if the window is the end of the body.
    ///
    /// ```
    /// use guard_core::{BodyFindingSink, Findings, RuleId};
    ///
    /// let id = RuleId::from_static("example.quoted");
    /// let window = b"token = \"abc"; // the closing quote is missing
    /// let mut findings = Findings::new();
    ///
    /// let mut sink = BodyFindingSink::new(&id, window, &mut findings);
    /// sink.record_partial(8);
    /// assert!(findings.as_slice().is_empty());
    /// ```
    pub fn record_partial(&mut self, start: usize) {
        if start > self.window.len() {
            self.invalid_span = true;
        } else if self.is_lost_afterwards(start) {
            self.overlong = true;
        } else if start < self.undecided {
            // What was decided on already must not be reported again.
            let decided = self.frame.decided.max(self.reported);
            let undecided = if start < decided { decided } else { start + 1 };
            self.undecided = self.undecided.min(undecided);
        }
    }

    /// Decides which of several overlapping windows reports a match, so that
    /// exactly one does. The end of the match decides.
    fn belongs_to_this_window(&mut self, context: &Range<usize>) -> bool {
        if context.end < self.frame.decided {
            return false;
        }
        if self.frame.base > 0 && context.start == 0 && !self.is_overlap_enough {
            // The byte before it is unknown, so it may not be a match at all. It
            // may also hide one that starts later.
            self.overlong = true;
            return false;
        }
        if self.frame.next_start.is_some() && context.end >= self.undecided {
            if !self.is_lost_afterwards(context.start) {
                return false;
            }
            // Better to report a part of it than nothing.
            self.overlong = true;
        }
        true
    }

    /// Returns whether the next window cannot recognize a match that starts at
    /// `start`.
    const fn is_lost_afterwards(&self, start: usize) -> bool {
        match self.frame.next_start {
            // Nothing is lost while windows still start with the body.
            Some(next) if self.frame.base + next > 0 => {
                start < next || (start == next && !self.is_overlap_enough)
            }
            _ => false,
        }
    }

    /// Returns whether [`record_partial`](Self::record_partial) has any effect.
    pub(crate) const fn has_next_window(&self) -> bool {
        self.frame.next_start.is_some()
    }

    /// Returns where the next window has to start deciding, relative to this
    /// one.
    pub(crate) const fn undecided(&self) -> usize {
        self.undecided
    }

    /// Returns whether a possible match was longer than the overlap.
    pub(crate) const fn is_overlong(&self) -> bool {
        self.overlong
    }

    /// Returns whether a finding was dropped because there were too many.
    /// Scanning can stop then.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.findings.is_truncated()
    }

    /// Returns whether a finding was dropped because its span was reversed or
    /// outside the window, or because its context did not contain the span.
    ///
    /// This is a bug in the scanner.
    #[must_use]
    pub const fn has_invalid_span(&self) -> bool {
        self.invalid_span
    }
}

impl fmt::Debug for BodyFindingSink<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BodyFindingSink")
            .field("rule_id", &self.rule_id)
            .field("window_len", &self.window.len())
            .field("findings_len", &self.findings.as_slice().len())
            .field("invalid_span", &self.invalid_span)
            .finish_non_exhaustive()
    }
}

/// A security check that needs only the body and can scan it in pieces.
///
/// Use [`Rule`](crate::Rule) for checks that need the URL, the headers or the
/// whole message.
///
/// A window is a slice of the body, or all of it. It can start or end in the
/// middle of a match or of a UTF-8 character. Scanners keep no state between
/// windows; the engine makes consecutive windows overlap instead, by as much as
/// [`overlap_requirement`](Self::overlap_requirement) asks for.
///
/// ```
/// use guard_core::{
///     BodyFindingDraft, BodyFindingSink, BodyScanner, FindingKind, Findings, GuardError,
///     OverlapRequirement, RuleId, Severity,
/// };
///
/// /// Finds `tok_` followed by 16 bytes.
/// struct TokenScanner(RuleId);
///
/// impl BodyScanner for TokenScanner {
///     fn id(&self) -> &RuleId {
///         &self.0
///     }
///
///     fn overlap_requirement(&self) -> OverlapRequirement {
///         OverlapRequirement::MaxBytes(20)
///     }
///
///     fn prefilter_literals(&self) -> &'static [&'static [u8]] {
///         &[b"tok_"]
///     }
///
///     fn scan_window(
///         &self,
///         window: &[u8],
///         sink: &mut BodyFindingSink<'_>,
///     ) -> Result<(), GuardError> {
///         for (start, candidate) in window.windows(20).enumerate() {
///             if candidate.starts_with(b"tok_") {
///                 let draft = BodyFindingDraft::new(FindingKind::SecretLeak, Severity::High);
///                 sink.record(start..start + candidate.len(), draft);
///             }
///         }
///         Ok(())
///     }
/// }
///
/// # fn main() -> Result<(), GuardError> {
/// let scanner = TokenScanner(RuleId::from_static("example.token"));
/// let window = b"key: tok_0123456789abcdef";
/// let mut findings = Findings::new();
/// let mut sink = BodyFindingSink::new(scanner.id(), window, &mut findings);
/// scanner.scan_window(window, &mut sink)?;
///
/// assert_eq!(findings.as_slice().len(), 1);
/// # Ok(())
/// # }
/// ```
pub trait BodyScanner: Send + Sync {
    /// Returns the stable identifier of this scanner.
    fn id(&self) -> &RuleId;

    /// Returns how many bytes must be seen together to recognize one match.
    fn overlap_requirement(&self) -> OverlapRequirement;

    /// Returns byte strings that decide whether a window is worth scanning.
    ///
    /// Every match, including its context, must contain at least one of them,
    /// ignoring ASCII case. A match without any is missed. If the list is
    /// empty, which is the default, every window is scanned.
    ///
    /// All scanners share one search for their literals, which costs about as
    /// much as a few simple regular expressions. Leave the list empty if the
    /// scanner itself is faster than that.
    fn prefilter_literals(&self) -> &'static [&'static [u8]] {
        &[]
    }

    /// Scans `window` and records every match in `sink`.
    ///
    /// # Errors
    ///
    /// Returns [`GuardError`] if the scan could not be completed. Findings
    /// recorded before the failure are kept.
    fn scan_window(&self, window: &[u8], sink: &mut BodyFindingSink<'_>) -> Result<(), GuardError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    static ID: RuleId = RuleId::from_static("test.scanner");
    const WINDOW: &[u8] = b"Bearer abcdef1234567890";

    fn draft() -> BodyFindingDraft {
        BodyFindingDraft::new(FindingKind::SecretLeak, Severity::High)
    }

    /// Records one finding and returns the findings and `has_invalid_span`.
    fn record(span: Range<usize>, draft: BodyFindingDraft) -> (Vec<SecurityFinding>, bool) {
        let mut findings = Findings::new();
        let mut sink = BodyFindingSink::new(&ID, WINDOW, &mut findings);
        sink.record(span, draft);
        let is_invalid = sink.has_invalid_span();
        (findings.into_vec(), is_invalid)
    }

    #[test]
    fn completes_the_draft_and_masks_the_evidence() {
        let expected = SecurityFinding::new(
            ID.clone(),
            FindingKind::SecretLeak,
            Severity::High,
            Location::Body { span: 7..23 },
        )
        .with_label("bearer-token")
        .with_evidence(Redacted::new(b"abcdef1234567890"));

        let (findings, is_invalid) = record(7..23, draft().with_label("bearer-token"));

        assert_eq!(findings, [expected]);
        assert!(!is_invalid);
        assert!(!format!("{findings:?}").contains("abcdef"));
    }

    #[test]
    fn context_does_not_change_what_is_reported() {
        assert_eq!(
            record(7..23, draft().with_context(0..23)),
            record(7..23, draft()),
        );
    }

    #[test]
    fn invalid_spans_are_dropped_and_flagged() {
        let reversed = Range { start: 9, end: 7 };
        for span in [7..24, 24..25, usize::MAX - 1..usize::MAX, reversed] {
            assert_eq!(record(span.clone(), draft()), (vec![], true), "{span:?}");
        }
    }

    #[test]
    fn context_must_contain_the_span_and_fit_in_the_window() {
        for context in [8..23, 0..22, 0..24] {
            let result = record(7..23, draft().with_context(context.clone()));
            assert_eq!(result, (vec![], true), "{context:?}");
        }
    }

    #[test]
    fn an_invalid_span_does_not_affect_later_findings() {
        let mut findings = Findings::new();
        let mut sink = BodyFindingSink::new(&ID, WINDOW, &mut findings);
        sink.record(0..100, draft());
        sink.record(7..23, draft());

        assert!(sink.has_invalid_span());
        assert!(!sink.is_truncated());
        assert_eq!(findings.as_slice().len(), 1);
    }

    #[test]
    fn respects_the_limit_of_the_collector() {
        let mut findings = Findings::with_limit(1);
        let mut sink = BodyFindingSink::new(&ID, WINDOW, &mut findings);
        sink.record(0..6, draft());
        assert!(!sink.is_truncated());

        sink.record(7..23, draft());
        assert!(sink.is_truncated());
        assert!(!sink.has_invalid_span());
        assert_eq!(findings.as_slice().len(), 1);
    }

    #[test]
    fn a_late_partial_match_does_not_take_back_what_was_recorded() {
        let frame = WindowFrame {
            base: 100,
            decided: 0,
            next_start: Some(3),
        };
        for (is_recorded, undecided) in [(false, 6), (true, 14)] {
            let mut findings = Findings::new();
            let mut sink = BodyFindingSink::framed(&ID, WINDOW, &mut findings, frame, false);
            if is_recorded {
                sink.record(7..13, draft());
            }
            sink.record_partial(5);
            assert_eq!(sink.undecided(), undecided);
        }
    }

    #[test]
    fn debug_hides_the_window_and_the_evidence() {
        let mut findings = Findings::new();
        let mut sink = BodyFindingSink::new(&ID, WINDOW, &mut findings);
        sink.record(7..23, draft());
        let output = format!("{sink:?}");

        assert!(!output.contains("abcd"), "{output}");

        assert!(output.contains("window_len: 23"), "{output}");
        assert!(!output.contains("Bearer"), "{output}");
        // A byte slice would be printed as numbers.
        assert!(!output.contains("66, 101"), "{output}");
    }
}
