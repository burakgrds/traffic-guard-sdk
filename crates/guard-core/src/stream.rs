use std::{fmt, mem, ops::Deref, sync::Arc};

use crate::{
    Findings, GuardEngine, GuardError, HttpMessage, InspectionReport, OverlapRequirement,
    body_scanner::WindowFrame,
    engine::{Check, scan},
};

/// Inspects a body that arrives in chunks, without storing all of it.
///
/// [`GuardEngine::inspect_stream`] and [`GuardEngine::inspect_stream_shared`]
/// create it. Give it every chunk with [`feed`](Self::feed), then call
/// [`finish`](Self::finish) for the report.
/// How the body is divided into chunks does not matter: secrets that cross
/// chunks are found too, and spans are relative to the whole body.
///
/// It stores at most twice the overlap and one byte of the body. See
/// [`max_overlap_bytes`](crate::GuardEngineBuilder::max_overlap_bytes).
///
/// # Limits
///
/// - A match longer than the overlap may be reported with only part of its
///   length, or not at all. The report is then not
///   [complete](InspectionReport::is_complete).
/// - A [`Rule`](crate::Rule) without a
///   [`body_scanner`](crate::Rule::body_scanner) never sees the body of a
///   stream. If it [needs the body](crate::Rule::needs_body), the report is not
///   complete either, unless the body is empty.
///
/// ```
/// use guard_core::{GuardEngine, GuardError, HttpMessage, HttpResponse, Location};
///
/// # fn main() -> Result<(), GuardError> {
/// let engine = GuardEngine::builder().with_default_rules().build()?;
/// let head = HttpMessage::Response(HttpResponse::new(200, &[], b""));
///
/// let mut stream = engine.inspect_stream(&head);
/// stream.feed(b"key = AKIAIOSF");
/// stream.feed(b"ODNN7EXAMPLE;");
/// let report = stream.finish();
///
/// assert!(report.is_complete());
/// let last = report.findings().last().map(|finding| &finding.location);
/// assert_eq!(last, Some(&Location::Body { span: 6..26 }));
/// # Ok(())
/// # }
/// ```
#[must_use = "call `finish` to get the report"]
pub struct StreamInspector<'e> {
    engine: EngineRef<'e>,
    findings: Findings,
    /// The index of the check that reported each finding.
    origins: Vec<usize>,
    errors: Vec<(usize, GuardError)>,
    states: Vec<CheckState>,
    /// The end of the body so far: bytes that were scanned already and are kept
    /// as overlap, then bytes that were not.
    buffer: Vec<u8>,
    /// How many bytes of `buffer` were scanned already.
    scanned: usize,
    /// How many bytes of the body were accepted.
    total: usize,
    body_truncated: bool,
}

/// The engine of a stream, borrowed or kept alive by the stream itself.
pub(crate) enum EngineRef<'e> {
    Borrowed(&'e GuardEngine),
    Shared(Arc<GuardEngine>),
}

impl Deref for EngineRef<'_> {
    type Target = GuardEngine;

    fn deref(&self) -> &GuardEngine {
        match self {
            Self::Borrowed(engine) => engine,
            Self::Shared(engine) => engine,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CheckState {
    has_failed: bool,
    is_overlong: bool,
    /// Matches that end before this position in the body were decided on.
    decided: usize,
}

/// Which scanners to run.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    /// Those that need no overlap. They get the chunks as they are.
    PerChunk,
    /// Those that need consecutive windows to overlap.
    Overlapping,
}

impl<'e> StreamInspector<'e> {
    pub(crate) fn new(engine: EngineRef<'e>, message: &HttpMessage<'_>) -> Self {
        let mut findings = Findings::with_limit(engine.max_findings);
        let mut origins = Vec::new();
        let mut errors = Vec::new();
        let head = message.with_body(&[]);
        for (index, check) in engine.checks.iter().enumerate() {
            if let Check::Rule(rule) = check {
                if let Err(error) = rule.inspect(&head, &mut findings) {
                    errors.push((index, error));
                }
                attribute_new_findings(&mut origins, &findings, index);
            }
        }
        let mut stream = Self {
            states: vec![CheckState::default(); engine.checks.len()],
            engine,
            findings,
            origins,
            errors,
            buffer: Vec::new(),
            scanned: 0,
            total: 0,
            body_truncated: false,
        };
        stream.feed(message.body());
        stream
    }

    /// Inspects the next chunk of the body.
    ///
    /// Bytes beyond
    /// [`max_stream_bytes`](crate::GuardEngineBuilder::max_stream_bytes) are
    /// ignored, and the report is marked as truncated.
    pub fn feed(&mut self, chunk: &[u8]) {
        let room = self.engine.max_stream_bytes.saturating_sub(self.total);
        let chunk = chunk.get(..room).map_or(chunk, |kept| {
            self.body_truncated |= kept.len() < chunk.len();
            kept
        });
        let base = self.total;
        self.total += chunk.len();
        if chunk.is_empty() || self.findings.is_truncated() {
            return;
        }

        self.scan(chunk, base, None, Group::PerChunk);
        self.feed_overlapping(chunk, base);
    }

    /// Scans `chunk`, which starts at `base`, so that every match no longer than
    /// the overlap lies completely within one window.
    fn feed_overlapping(&mut self, chunk: &[u8], base: usize) {
        let overlap = self.engine.overlap;
        let mut rest = chunk;
        while !rest.is_empty() {
            if self.buffer.is_empty() && rest.len() > overlap {
                let position = base + (chunk.len() - rest.len());
                self.scan_in_place(rest, position);
                return;
            }

            // Small chunks collect here until a scan is worth it. Otherwise
            // every single byte could cause a scan of the whole overlap.
            let full = self.scanned.saturating_add(overlap).saturating_add(1);
            let missing = full.saturating_sub(self.buffer.len());
            let (taken, next) = rest.split_at(missing.min(rest.len()));
            self.buffer.extend_from_slice(taken);
            if self.buffer.len() < full {
                return;
            }
            let position = base + (chunk.len() - next.len());
            self.scan_buffer(position, true);

            // If the overlap before `next` is part of this chunk, the remainder
            // needs no copy.
            if next.len() > overlap && taken.len() >= overlap {
                let start = chunk.len() - next.len() - overlap;
                let window = chunk.get(start..).unwrap_or_default();
                self.scan_in_place(window, position - overlap);
                return;
            }
            self.buffer.drain(..self.buffer.len() - overlap);
            self.scanned = self.buffer.len();
            rest = next;
        }
    }

    /// Scans a window that is longer than the overlap, and keeps its end.
    fn scan_in_place(&mut self, window: &[u8], base: usize) {
        let next_start = window.len().saturating_sub(self.engine.overlap);
        self.scan(window, base, Some(next_start), Group::Overlapping);
        self.buffer.clear();
        self.buffer
            .extend_from_slice(window.get(next_start..).unwrap_or_default());
        self.scanned = self.buffer.len();
    }

    /// Scans the buffer, which ends at `end`.
    fn scan_buffer(&mut self, end: usize, has_more: bool) {
        let buffer = mem::take(&mut self.buffer);
        let next_start = has_more.then(|| buffer.len().saturating_sub(self.engine.overlap));
        self.scan(&buffer, end - buffer.len(), next_start, Group::Overlapping);
        self.buffer = buffer;
    }

    /// Scans `window`, which starts at `base`. `next_start` is where the window
    /// after it starts, if there is one.
    fn scan(&mut self, window: &[u8], base: usize, next_start: Option<usize>, group: Group) {
        // Borrows the fields one by one: the engine is read while the others
        // change.
        let Self {
            engine,
            findings,
            origins,
            errors,
            states,
            ..
        } = self;
        if findings.is_truncated() {
            return;
        }
        let group_of = |requirement| match requirement {
            OverlapRequirement::None => Group::PerChunk,
            OverlapRequirement::MaxBytes(_) | OverlapRequirement::Unbounded => Group::Overlapping,
        };
        let mut scanners = engine
            .checks
            .iter()
            .enumerate()
            .filter_map(|(index, check)| Some((index, check, check.body_scanner()?)))
            .filter(|(_, _, scanner)| group_of(scanner.overlap_requirement()) == group)
            .peekable();
        if scanners.peek().is_none() {
            return;
        }

        let selected = engine.prefilter.select(window);
        for (index, check, scanner) in scanners {
            let is_unbounded = scanner.overlap_requirement() == OverlapRequirement::Unbounded;
            // The literal of a long match may be yet to come. The scanner has to
            // run anyway, to report where the match starts.
            let may_go_on = is_unbounded && next_start.is_some();
            let is_selected = selected.get(index).is_some_and(|is_selected| *is_selected);
            if !is_selected && !may_go_on {
                continue;
            }
            let decided = match group {
                Group::PerChunk => 0,
                Group::Overlapping => states.get(index).map_or(0, |state| state.decided),
            };
            let frame = WindowFrame {
                base,
                decided: decided.saturating_sub(base),
                next_start,
            };
            let outcome = scan(check.id(), scanner, window, frame, !is_unbounded, findings);
            attribute_new_findings(origins, findings, index);
            if let Some(state) = states.get_mut(index) {
                state.is_overlong |= outcome.is_overlong;
                state.decided = base + outcome.undecided;
                // A scanner that fails on every window must not fill the memory.
                if !state.has_failed && !outcome.errors.is_empty() {
                    state.has_failed = true;
                    errors.extend(outcome.errors.into_iter().map(|error| (index, error)));
                }
            }
        }
    }

    /// Ends the body and returns the report.
    ///
    /// Findings are grouped by rule, as in the report of
    /// [`GuardEngine::inspect`].
    pub fn finish(mut self) -> InspectionReport {
        if self.total == 0 {
            // Scanners without literals also run on an empty body.
            self.scan(&[], 0, None, Group::PerChunk);
            self.scan(&[], 0, None, Group::Overlapping);
        } else if !self.buffer.is_empty() {
            self.scan_buffer(self.total, false);
        }

        for (index, (check, state)) in self.engine.checks.iter().zip(&self.states).enumerate() {
            if let Check::Rule(rule) = check {
                if self.total > 0 && rule.body_scanner().is_none() && rule.needs_body() {
                    let error = GuardError::Rule {
                        rule_id: rule.id().clone(),
                        source: "the rule cannot inspect the body of a stream".into(),
                    };
                    self.errors.push((index, error));
                }
            }
            if state.is_overlong {
                let error = GuardError::Rule {
                    rule_id: check.id().clone(),
                    source: "a possible match was longer than the overlap between chunks".into(),
                };
                self.errors.push((index, error));
            }
        }
        self.errors.sort_by_key(|(index, _)| *index);
        self.findings.sort_by_origin(&self.origins);
        let errors = self.errors.into_iter().map(|(_, error)| error).collect();
        self.engine
            .report(self.findings, errors, self.body_truncated)
    }
}

/// Notes that the check at `index` reported the findings without an origin.
fn attribute_new_findings(origins: &mut Vec<usize>, findings: &Findings, index: usize) {
    origins.resize(findings.as_slice().len(), index);
}

// Shows how much is buffered and found, never what: the masking is applied only
// when the stream ends.
impl fmt::Debug for StreamInspector<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamInspector")
            .field("engine", &*self.engine)
            .field("findings_len", &self.findings.as_slice().len())
            .field("errors", &self.errors)
            .field("buffer_len", &self.buffer.len())
            .field("total", &self.total)
            .field("body_truncated", &self.body_truncated)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use proptest::{collection::vec, prelude::*};

    use crate::{
        BodyFindingSink, BodyScanner, GuardEngine, GuardError, HttpMessage, HttpRequest,
        OverlapRequirement, RuleId,
    };

    /// Finds nothing, and needs the given overlap.
    struct Silent(RuleId, usize);

    impl BodyScanner for Silent {
        fn id(&self) -> &RuleId {
            &self.0
        }

        fn overlap_requirement(&self) -> OverlapRequirement {
            OverlapRequirement::MaxBytes(self.1)
        }

        fn scan_window(&self, _: &[u8], _: &mut BodyFindingSink<'_>) -> Result<(), GuardError> {
            Ok(())
        }
    }

    #[test]
    fn buffer_stays_within_its_bound_for_any_chunks() {
        for overlap in [0, 1, 64, 300] {
            let engine = GuardEngine::builder()
                .body_scanner(Silent(RuleId::from_static("test.silent"), overlap))
                .build()
                .unwrap();
            assert_eq!(engine.overlap, overlap);
            let head = HttpMessage::Request(HttpRequest::new("POST", "/", &[], b""));
            proptest!(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() }, |(chunks in vec(vec(any::<u8>(), 0..=512), 0..20))| {
                let mut stream = engine.inspect_stream(&head);
                for chunk in &chunks {
                    stream.feed(chunk);
                    prop_assert!(stream.buffer.len() <= 2 * overlap + 1);
                }
            });
        }
    }

    #[test]
    fn buffer_stays_within_its_bound() {
        const OVERLAP: usize = 100;
        let engine = GuardEngine::builder()
            .with_default_rules()
            .max_overlap_bytes(OVERLAP)
            .build()
            .unwrap();
        let head = HttpMessage::Request(HttpRequest::new("POST", "/", &[], b""));
        let body = vec![b'a'; 5_000];
        for size in [1, 7, 99, 100, 101, 102, 201, 202, 999, 5_000] {
            let mut stream = engine.inspect_stream(&head);
            for chunk in body.chunks(size) {
                stream.feed(chunk);
                assert!(stream.buffer.len() <= 2 * OVERLAP + 1, "{size}");
                assert!(stream.buffer.capacity() <= 4 * OVERLAP + 2, "{size}");
            }
            assert_eq!(stream.total, body.len());
            assert!(stream.finish().is_complete());
        }
    }
}
