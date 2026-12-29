//! Uses `guard-core` the way an external crate would.

use std::{error::Error, thread};

use guard_core::{
    FindingKind, Findings, GuardError, Header, HttpMessage, HttpRequest, HttpResponse, Location,
    Redacted, Rule, RuleId, SecurityFinding, Severity,
};

const MARKER: &[u8] = b"tok_";
const TOKEN: &[u8] = b"tok_0123456789abcdef";

/// Reports tokens in the body, and fails on bodies that end with `!`.
struct TokenRule {
    id: RuleId,
}

impl TokenRule {
    fn boxed() -> Box<dyn Rule> {
        Box::new(Self {
            id: RuleId::from_static("test.token"),
        })
    }
}

impl Rule for TokenRule {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn inspect(
        &self,
        message: &HttpMessage<'_>,
        findings: &mut Findings,
    ) -> Result<(), GuardError> {
        let body = message.body();
        for (start, window) in body.windows(TOKEN.len()).enumerate() {
            if window.starts_with(MARKER) {
                findings.push(
                    SecurityFinding::new(
                        self.id.clone(),
                        FindingKind::SecretLeak,
                        Severity::High,
                        Location::Body {
                            span: start..start + window.len(),
                        },
                    )
                    .with_evidence(Redacted::new(window)),
                );
            }
        }
        if body.ends_with(b"!") {
            return Err(GuardError::Rule {
                rule_id: self.id.clone(),
                source: "unsupported body".into(),
            });
        }
        Ok(())
    }
}

#[test]
fn finding_outlives_the_message_and_hides_the_secret() {
    let rule = TokenRule::boxed();
    let mut findings = Findings::new();
    {
        let body = [&[0xFF, 0xFE], TOKEN].concat(); // leading bytes are not UTF-8
        let headers = [Header::new("Content-Type", b"application/octet-stream")];
        let message = HttpMessage::Response(HttpResponse::new(200, &headers, &body));
        rule.inspect(&message, &mut findings).unwrap();
    }

    let findings = findings.into_vec();
    assert_eq!(findings.len(), 1);
    assert_eq!(&findings[0].rule_id, rule.id());
    assert_eq!(findings[0].location, Location::Body { span: 2..22 });
    let evidence = findings[0].evidence.as_ref().map(Redacted::as_str);
    assert_eq!(evidence, Some("tok_…[20 bytes]"));
    assert!(!format!("{findings:?}").contains("0123456789"));
}

#[test]
fn failing_rule_keeps_earlier_findings_and_its_cause() {
    let body = [TOKEN, b"!"].concat();
    let message = HttpMessage::Request(HttpRequest::new("POST", "/", &[], &body));
    let mut findings = Findings::new();

    let error = TokenRule::boxed()
        .inspect(&message, &mut findings)
        .unwrap_err();

    assert_eq!(findings.as_slice().len(), 1);
    assert_eq!(error.to_string(), "rule `test.token` failed");
    assert_eq!(error.source().unwrap().to_string(), "unsupported body");
}

#[test]
fn one_rule_is_shared_by_several_threads() {
    let rule = TokenRule::boxed();

    let counts: Vec<usize> = thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|copies| {
                let rule = &rule;
                scope.spawn(move || {
                    let body = TOKEN.repeat(copies);
                    let message = HttpMessage::Request(HttpRequest::new("POST", "/", &[], &body));
                    let mut findings = Findings::new();
                    rule.inspect(&message, &mut findings).unwrap();
                    findings.into_vec().len()
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });

    assert_eq!(counts, [0, 1, 2, 3]);
}

#[test]
fn findings_and_errors_can_cross_threads() {
    fn assert_send_sync<T: Send + Sync + 'static>() {}

    assert_send_sync::<SecurityFinding>();
    assert_send_sync::<Findings>();
    assert_send_sync::<GuardError>();
}
