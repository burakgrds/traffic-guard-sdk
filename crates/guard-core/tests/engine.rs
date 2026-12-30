//! Exercises `GuardEngine` through the public API.

use std::error::Error;

use guard_core::{
    FindingKind, Findings, GuardEngine, GuardError, Header, HttpMessage, HttpRequest, HttpResponse,
    Location, Masking, Redacted, Rule, RuleId, SecretLeaks, SecurityFinding, SecurityHeaders,
    Severity,
};

const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

/// Reports the whole body once, then fails if told to.
struct BodyRule {
    id: RuleId,
    fails: bool,
}

impl BodyRule {
    fn new(id: &'static str, fails: bool) -> Self {
        let id = RuleId::from_static(id);
        Self { id, fails }
    }
}

impl Rule for BodyRule {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn inspect(
        &self,
        message: &HttpMessage<'_>,
        findings: &mut Findings,
    ) -> Result<(), GuardError> {
        let body = message.body();
        findings.push(
            SecurityFinding::new(
                self.id.clone(),
                FindingKind::Custom("body".into()),
                Severity::Info,
                Location::Body {
                    span: 0..body.len(),
                },
            )
            .with_evidence(Redacted::new(body)),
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

fn post(body: &[u8]) -> HttpMessage<'_> {
    HttpMessage::Request(HttpRequest::new("POST", "/", &[], body))
}

#[test]
fn default_rules_report_both_kinds() {
    let engine = GuardEngine::builder().with_default_rules().build().unwrap();
    let headers = [Header::new("Content-Type", b"text/html")];
    let message = HttpMessage::Response(HttpResponse::new(200, &headers, KEY.as_bytes()));

    let report = engine.inspect(&message);

    assert!(report.is_complete());
    let kinds: Vec<_> = report.findings().iter().map(|f| &f.kind).collect();
    assert_eq!(
        kinds,
        [
            &FindingKind::MissingHeader,
            &FindingKind::MissingHeader,
            &FindingKind::MissingHeader,
            &FindingKind::SecretLeak,
        ]
    );
    assert!(!format!("{report:?}").contains(KEY));
}

#[test]
fn body_limit_is_exact() {
    let inspect = |limit: usize| {
        GuardEngine::builder()
            .rule(SecretLeaks::new().unwrap())
            .max_body_bytes(limit)
            .build()
            .unwrap()
            .inspect(&post(KEY.as_bytes()))
    };

    let whole = inspect(KEY.len());
    assert_eq!(whole.findings().len(), 1);
    assert!(whole.is_complete());

    let cut = inspect(KEY.len() - 1);
    assert!(cut.findings().is_empty());
    assert!(cut.is_body_truncated());
    assert!(!cut.is_complete());

    assert!(inspect(0).is_body_truncated());
}

#[test]
fn oversized_body_is_inspected_up_to_the_default_limit() {
    let engine = GuardEngine::builder().with_default_rules().build().unwrap();
    let padding = " ".repeat(2 * 1024 * 1024);

    let early = format!("{KEY}{padding}");
    let report = engine.inspect(&post(early.as_bytes()));
    assert_eq!(report.findings().len(), 1);
    assert!(report.is_body_truncated());

    let late = format!("{padding}{KEY}");
    let report = engine.inspect(&post(late.as_bytes()));
    assert!(report.findings().is_empty());
    assert!(report.is_body_truncated());
}

#[test]
fn a_body_full_of_secrets_cannot_hide_header_findings() {
    let engine = GuardEngine::builder()
        .with_default_rules()
        .max_findings(5)
        .build()
        .unwrap();
    let body = format!("{KEY} ").repeat(100);
    let message = HttpMessage::Response(HttpResponse::new(200, &[], body.as_bytes()));

    let report = engine.inspect(&message);

    assert!(report.is_findings_truncated());
    assert!(!report.is_complete());
    let missing = |f: &&SecurityFinding| f.kind == FindingKind::MissingHeader;
    assert_eq!(report.findings().iter().filter(missing).count(), 2);
    assert_eq!(report.into_findings().len(), 5);
}

#[test]
fn failing_rule_does_not_stop_the_others() {
    let engine = GuardEngine::builder()
        .rule(BodyRule::new("test.broken", true))
        .rule(BodyRule::new("test.healthy", false))
        .build()
        .unwrap();

    let report = engine.inspect(&post(b"body"));

    assert_eq!(report.findings().len(), 2);
    assert_eq!(report.errors().len(), 1);
    assert_eq!(report.errors()[0].to_string(), "rule `test.broken` failed");
    assert_eq!(report.errors()[0].source().unwrap().to_string(), "broken");
    assert!(!report.is_complete());
}

#[test]
fn full_masking_covers_custom_rules() {
    let evidence = |masking: Masking| -> Vec<String> {
        GuardEngine::builder()
            .with_default_rules()
            .rule(BodyRule::new("test.custom", false))
            .masking(masking)
            .build()
            .unwrap()
            .inspect(&post(KEY.as_bytes()))
            .findings()
            .iter()
            .filter_map(|f| f.evidence.as_ref().map(ToString::to_string))
            .collect()
    };

    assert_eq!(evidence(Masking::Prefix), ["AKIA…[20 bytes]"; 2]);
    assert_eq!(evidence(Masking::Full), ["…[20 bytes]"; 2]);
}

#[test]
fn misconfiguration_is_an_error() {
    let empty = GuardEngine::builder().build();
    assert!(matches!(empty, Err(GuardError::NoRules)));

    let duplicate = GuardEngine::builder()
        .with_default_rules()
        .rule(SecurityHeaders::new().without_hsts())
        .build();
    assert!(matches!(
        duplicate,
        Err(GuardError::DuplicateRule { rule_id }) if rule_id.as_str() == "core.security-headers"
    ));
}

#[test]
fn stream_settings_are_stored_and_do_not_affect_inspect() {
    let default = GuardEngine::builder().with_default_rules().build().unwrap();
    let output = format!("{default:?}");
    assert!(output.contains("max_overlap_bytes: 65536"), "{output}");
    assert!(output.contains("max_stream_bytes: 16777216"), "{output}");

    let engine = GuardEngine::builder()
        .with_default_rules()
        .max_overlap_bytes(64)
        .max_stream_bytes(1)
        .build()
        .unwrap();
    let output = format!("{engine:?}");
    assert!(output.contains("max_overlap_bytes: 64"), "{output}");
    assert!(output.contains("max_stream_bytes: 1,"), "{output}");

    let report = engine.inspect(&post(KEY.as_bytes()));
    assert_eq!(report.findings().len(), 1);
    assert!(report.is_complete());
}

#[test]
fn engine_can_be_shared_between_threads() {
    fn assert_send_sync<T: Send + Sync + 'static>() {}
    assert_send_sync::<GuardEngine>();
}
