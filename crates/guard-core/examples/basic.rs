//! Inspects one response with the built-in rules.
//!
//! Run with `cargo run --example basic`.

use guard_core::{GuardEngine, GuardError, Header, HttpMessage, HttpResponse};

fn main() -> Result<(), GuardError> {
    let engine = GuardEngine::builder().with_default_rules().build()?;

    let headers = [Header::new("Content-Type", b"text/html")];
    let body = b"<script>const key = 'AKIAIOSFODNN7EXAMPLE';</script>";
    let message = HttpMessage::Response(HttpResponse::new(200, &headers, body));

    let report = engine.inspect(&message);
    for finding in report.findings() {
        println!(
            "{:?} {:?} at {:?}",
            finding.severity, finding.kind, finding.location
        );
        if let Some(evidence) = &finding.evidence {
            println!("  evidence: {evidence}");
        }
    }
    println!("complete: {}", report.is_complete());
    Ok(())
}
