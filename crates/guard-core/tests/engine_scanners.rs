//! Exercises body scanners through `GuardEngine`.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use guard_core::{
    BodyFindingDraft, BodyFindingSink, BodyScanner, FindingKind, Findings, GuardEngine, GuardError,
    HttpMessage, HttpRequest, Location, Masking, OverlapRequirement, Rule, RuleId, SecretLeaks,
    SecurityFinding, Severity,
};

const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

/// Reports `span` of every window it is given, and counts the windows.
struct SpanScanner {
    id: RuleId,
    literals: &'static [&'static [u8]],
    span: std::ops::Range<usize>,
    fails: bool,
    runs: Arc<AtomicUsize>,
}

impl SpanScanner {
    fn new(id: &'static str, literals: &'static [&'static [u8]]) -> Self {
        Self {
            id: RuleId::from_static(id),
            literals,
            span: 0..1,
            fails: false,
            runs: Arc::default(),
        }
    }
}

impl BodyScanner for SpanScanner {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn overlap_requirement(&self) -> OverlapRequirement {
        OverlapRequirement::None
    }

    fn prefilter_literals(&self) -> &'static [&'static [u8]] {
        self.literals
    }

    fn scan_window(&self, _: &[u8], sink: &mut BodyFindingSink<'_>) -> Result<(), GuardError> {
        self.runs.fetch_add(1, Ordering::Relaxed);
        let kind = FindingKind::Custom("span".into());
        sink.record(
            self.span.clone(),
            BodyFindingDraft::new(kind, Severity::Info),
        );
        if self.fails {
            return Err(GuardError::Rule {
                rule_id: self.id.clone(),
                source: "broken".into(),
            });
        }
        Ok(())
    }
}

/// Reports the length of the body it receives, and scans the body separately.
struct MixedRule {
    id: RuleId,
    scanner: SpanScanner,
}

impl Rule for MixedRule {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn inspect(
        &self,
        message: &HttpMessage<'_>,
        findings: &mut Findings,
    ) -> Result<(), GuardError> {
        findings.push(SecurityFinding::new(
            self.id.clone(),
            FindingKind::Custom("whole".into()),
            Severity::Info,
            Location::Body {
                span: 0..message.body().len(),
            },
        ));
        Ok(())
    }

    fn body_scanner(&self) -> Option<&dyn BodyScanner> {
        Some(&self.scanner)
    }
}

fn post(body: &[u8]) -> HttpMessage<'_> {
    HttpMessage::Request(HttpRequest::new("POST", "/", &[], body))
}

#[test]
fn scanner_runs_once_and_only_if_a_literal_occurs() {
    let filtered = SpanScanner::new("test.filtered", &[b"tok_", b"ok_"]);
    let unfiltered = SpanScanner::new("test.unfiltered", &[]);
    let (filtered_runs, unfiltered_runs) = (filtered.runs.clone(), unfiltered.runs.clone());
    let engine = GuardEngine::builder()
        .body_scanner(filtered)
        .body_scanner(unfiltered)
        .build()
        .unwrap();

    assert_eq!(engine.inspect(&post(b"nothing")).findings().len(), 1);
    assert_eq!(filtered_runs.load(Ordering::Relaxed), 0);

    let report = engine.inspect(&post(b"TOK_ tok_ ok_ tok_"));
    assert_eq!(report.findings().len(), 2);
    assert!(report.is_complete());
    assert_eq!(filtered_runs.load(Ordering::Relaxed), 1);
    assert_eq!(unfiltered_runs.load(Ordering::Relaxed), 2);
}

#[test]
fn findings_keep_the_order_in_which_checks_were_added() {
    let engine = GuardEngine::builder()
        .body_scanner(SpanScanner::new("test.first", &[]))
        .rule(SecretLeaks::new().unwrap())
        .body_scanner(SpanScanner::new("test.last", &[]))
        .build()
        .unwrap();
    let target = format!("/?k={KEY}");
    let request = HttpRequest::new("POST", &target, &[], KEY.as_bytes());

    let report = engine.inspect(&HttpMessage::Request(request));

    let found: Vec<_> = report
        .findings()
        .iter()
        .map(|f| (f.rule_id.as_str(), f.location.clone()))
        .collect();
    assert_eq!(
        found,
        [
            ("test.first", Location::Body { span: 0..1 }),
            ("core.secret-leak", Location::Url { span: 4..24 }),
            ("core.secret-leak", Location::Body { span: 0..20 }),
            ("test.last", Location::Body { span: 0..1 }),
        ]
    );
}

#[test]
fn rule_with_a_scanner_gets_an_empty_body_and_owns_all_findings() {
    let engine = GuardEngine::builder()
        .rule(MixedRule {
            id: RuleId::from_static("test.mixed"),
            scanner: SpanScanner::new("test.inner", &[]),
        })
        .build()
        .unwrap();

    let report = engine.inspect(&post(b"body"));

    let spans: Vec<_> = report.findings().iter().map(|f| &f.location).collect();
    assert_eq!(
        spans,
        [
            &Location::Body { span: 0..0 },
            &Location::Body { span: 0..1 }
        ]
    );
    let mut ids = report.findings().iter().map(|f| f.rule_id.as_str());
    assert!(ids.all(|id| id == "test.mixed"));
}

#[test]
fn scanner_problems_make_the_report_incomplete() {
    let mut out_of_range = SpanScanner::new("test.range", &[]);
    out_of_range.span = 0..100;
    let mut broken = SpanScanner::new("test.broken", &[]);
    broken.fails = true;
    let engine = GuardEngine::builder()
        .body_scanner(out_of_range)
        .body_scanner(broken)
        .body_scanner(SpanScanner::new("test.healthy", &[]))
        .build()
        .unwrap();

    let report = engine.inspect(&post(b"body"));

    assert_eq!(report.findings().len(), 2);
    let errors: Vec<_> = report.errors().iter().map(ToString::to_string).collect();
    assert_eq!(
        errors,
        ["rule `test.range` failed", "rule `test.broken` failed"]
    );
    assert!(!report.is_complete());
}

#[test]
fn limits_and_masking_apply_to_scanners() {
    let mut scanner = SpanScanner::new("test.span", &[]);
    scanner.span = 0..20;
    let engine = GuardEngine::builder()
        .body_scanner(scanner)
        .body_scanner(SpanScanner::new("test.dropped", &[]))
        .max_body_bytes(20)
        .max_findings(1)
        .masking(Masking::Full)
        .build()
        .unwrap();

    let report = engine.inspect(&post(format!("{KEY} and more").as_bytes()));

    assert!(report.is_body_truncated());
    assert!(report.is_findings_truncated());
    let evidence = report.findings()[0].evidence.as_ref().unwrap();
    assert_eq!(evidence.as_str(), "…[20 bytes]");
}

#[test]
fn scanner_and_rule_cannot_share_an_identifier() {
    let duplicate = GuardEngine::builder()
        .with_default_rules()
        .body_scanner(SpanScanner::new("core.secret-leak", &[]))
        .build();

    assert!(matches!(duplicate, Err(GuardError::DuplicateRule { .. })));
}
