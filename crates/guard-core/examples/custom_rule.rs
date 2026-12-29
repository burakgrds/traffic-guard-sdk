//! Adds a rule of your own next to a built-in one.
//!
//! Run with `cargo run --example custom_rule`.

use guard_core::{
    FindingKind, Findings, GuardEngine, GuardError, HttpMessage, HttpResponse, Location, Rule,
    RuleId, SecretLeaks, SecurityFinding, Severity,
};

/// Reports internal host names in response bodies.
struct InternalHost {
    id: RuleId,
    suffix: &'static [u8],
}

impl Rule for InternalHost {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn inspect(
        &self,
        message: &HttpMessage<'_>,
        findings: &mut Findings,
    ) -> Result<(), GuardError> {
        let HttpMessage::Response(response) = message else {
            return Ok(());
        };
        let windows = response.body.windows(self.suffix.len());
        for (start, window) in windows.enumerate() {
            if window == self.suffix {
                findings.push(SecurityFinding::new(
                    self.id.clone(),
                    FindingKind::Custom("internal-host".into()),
                    Severity::Medium,
                    Location::Body {
                        span: start..start + window.len(),
                    },
                ));
            }
        }
        Ok(())
    }
}

fn main() -> Result<(), GuardError> {
    let engine = GuardEngine::builder()
        .rule(SecretLeaks::new()?)
        .rule(InternalHost {
            id: RuleId::from_static("my-company.internal-host"),
            suffix: b".corp.internal",
        })
        .build()?;

    let body = b"upstream db01.corp.internal timed out";
    let message = HttpMessage::Response(HttpResponse::new(502, &[], body));

    for finding in engine.inspect(&message).findings() {
        println!("{}: {:?}", finding.rule_id, finding.location);
    }
    Ok(())
}
