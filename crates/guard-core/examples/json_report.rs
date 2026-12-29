//! Prints a report as JSON.
//!
//! Run with `cargo run --example json_report --features serde`.

use std::error::Error;

use guard_core::{GuardEngine, HttpMessage, HttpRequest, Masking};

fn main() -> Result<(), Box<dyn Error>> {
    let engine = GuardEngine::builder()
        .with_default_rules()
        .masking(Masking::Full)
        .build()?;

    let request = HttpRequest::new("GET", "/export?key=AKIAIOSFODNN7EXAMPLE", &[], b"");
    let report = engine.inspect(&HttpMessage::Request(request));

    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
