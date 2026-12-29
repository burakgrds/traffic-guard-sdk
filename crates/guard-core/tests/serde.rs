//! Pins the JSON format, which is part of the public API.

use guard_core::{
    FindingKind, Findings, GuardEngine, GuardError, HttpMessage, HttpRequest, Location, Redacted,
    Rule, RuleId, SecurityFinding, Severity,
};
use serde_json::{json, to_value};

#[test]
fn finding_format() {
    let finding = SecurityFinding::new(
        RuleId::from_static("core.secret-leak"),
        FindingKind::SecretLeak,
        Severity::High,
        Location::Body { span: 9..29 },
    );
    assert_eq!(
        to_value(finding.clone()).unwrap(),
        json!({
            "rule_id": "core.secret-leak",
            "kind": "secret_leak",
            "severity": "high",
            "location": { "type": "body", "start": 9, "end": 29 },
            "label": null,
            "evidence": null,
        })
    );

    let detailed = finding
        .with_label("aws-access-key")
        .with_evidence(Redacted::new(b"AKIAIOSFODNN7EXAMPLE"));
    let value = to_value(detailed).unwrap();
    assert_eq!(value["label"], "aws-access-key");
    assert_eq!(value["evidence"], "AKIA…[20 bytes]");
}

#[test]
fn every_variant_format() {
    let severities = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];
    assert_eq!(
        to_value(severities).unwrap(),
        json!(["info", "low", "medium", "high", "critical"])
    );

    let kinds = [
        FindingKind::SecretLeak,
        FindingKind::MissingHeader,
        FindingKind::Custom("secret_leak".into()),
    ];
    assert_eq!(
        to_value(kinds).unwrap(),
        json!(["secret_leak", "missing_header", "custom:secret_leak"])
    );

    let locations = [
        Location::Url { span: 0..3 },
        Location::Header {
            name: "X-Test".to_owned(),
        },
    ];
    assert_eq!(
        to_value(locations).unwrap(),
        json!([
            { "type": "url", "start": 0, "end": 3 },
            { "type": "header", "name": "X-Test" },
        ])
    );
}

struct Failing(RuleId);

impl Rule for Failing {
    fn id(&self) -> &RuleId {
        &self.0
    }

    fn inspect(&self, _: &HttpMessage<'_>, _: &mut Findings) -> Result<(), GuardError> {
        Err(GuardError::Rule {
            rule_id: self.0.clone(),
            source: "cannot parse hunter2".into(),
        })
    }
}

#[test]
fn report_format_omits_error_causes() {
    let engine = GuardEngine::builder()
        .rule(Failing(RuleId::from_static("my.rule")))
        .max_body_bytes(1)
        .build()
        .unwrap();
    let message = HttpMessage::Request(HttpRequest::new("POST", "/", &[], b"hunter2"));

    assert_eq!(
        to_value(engine.inspect(&message)).unwrap(),
        json!({
            "complete": false,
            "body_truncated": true,
            "findings_truncated": false,
            "errors": ["rule `my.rule` failed"],
            "findings": [],
        })
    );
}
