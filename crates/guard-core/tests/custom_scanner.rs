//! Implements `BodyScanner` the way an external crate would.

use std::{error::Error, thread};

use guard_core::{
    BodyFindingDraft, BodyFindingSink, BodyScanner, FindingKind, Findings, GuardError, Location,
    OverlapRequirement, RuleId, Severity,
};

const TOKEN: &[u8] = b"tok_0123456789abcdef";

/// Reports tokens, and fails on windows that end with `!`.
struct TokenScanner {
    id: RuleId,
}

impl TokenScanner {
    fn boxed() -> Box<dyn BodyScanner> {
        Box::new(Self {
            id: RuleId::from_static("test.token"),
        })
    }
}

impl BodyScanner for TokenScanner {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn overlap_requirement(&self) -> OverlapRequirement {
        OverlapRequirement::MaxBytes(TOKEN.len())
    }

    fn scan_window(&self, window: &[u8], sink: &mut BodyFindingSink<'_>) -> Result<(), GuardError> {
        for (start, candidate) in window.windows(TOKEN.len()).enumerate() {
            if candidate.starts_with(b"tok_") {
                let draft = BodyFindingDraft::new(FindingKind::SecretLeak, Severity::High);
                sink.record(start..start + candidate.len(), draft);
            }
        }
        if window.ends_with(b"!") {
            return Err(GuardError::Rule {
                rule_id: self.id.clone(),
                source: "unsupported window".into(),
            });
        }
        Ok(())
    }
}

fn scan(scanner: &dyn BodyScanner, window: &[u8]) -> (Findings, Result<(), GuardError>) {
    let mut findings = Findings::new();
    let mut sink = BodyFindingSink::new(scanner.id(), window, &mut findings);
    let result = scanner.scan_window(window, &mut sink);
    (findings, result)
}

#[test]
fn scanner_without_literals_runs_on_every_window() {
    assert!(TokenScanner::boxed().prefilter_literals().is_empty());
}

#[test]
fn failing_scanner_keeps_earlier_findings_and_its_cause() {
    let window = [b"\xFF\xFE", TOKEN, b"!"].concat(); // starts with invalid UTF-8

    let (findings, result) = scan(&*TokenScanner::boxed(), &window);

    assert_eq!(findings.as_slice().len(), 1);
    assert_eq!(
        findings.as_slice()[0].location,
        Location::Body { span: 2..22 }
    );
    let error = result.unwrap_err();
    assert_eq!(error.source().unwrap().to_string(), "unsupported window");
}

#[test]
fn one_scanner_is_shared_by_several_threads() {
    let scanner = TokenScanner::boxed();

    let counts: Vec<usize> = thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|copies| {
                let scanner = &*scanner;
                scope.spawn(move || {
                    let (findings, result) = scan(scanner, &TOKEN.repeat(copies));
                    result.unwrap();
                    findings.into_vec().len()
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });

    assert_eq!(counts, [0, 1, 2, 3]);
}
