//! Measures how long the built-in rules take.
//!
//! ```sh
//! cargo bench -p guard-core
//! ```

use std::{hint::black_box, time::Duration};

use criterion::{BenchmarkId, Criterion, Throughput};
use guard_core::{GuardEngine, GuardError, HttpMessage, HttpRequest};

const MIB: usize = 1024 * 1024;
const JSON: &str = r#"{"id": 48213, "name": "Ada Lovelace", "email": "ada@example.com", "tags": ["alpha", "beta"], "active": true, "note": "Lorem ipsum dolor sit amet"},"#;

fn main() -> Result<(), GuardError> {
    let engine = GuardEngine::builder()
        .with_default_rules()
        .max_body_bytes(4 * MIB)
        .build()?;
    let mut criterion = Criterion::default()
        .sample_size(30)
        .warm_up_time(Duration::from_millis(500))
        .measurement_time(Duration::from_secs(2))
        .configure_from_args();
    whole_bodies(&mut criterion, &engine);
    streams(&mut criterion, &engine);
    criterion.final_summary();
    Ok(())
}

fn post(body: &[u8]) -> HttpMessage<'_> {
    HttpMessage::Request(HttpRequest::new("POST", "/items?page=2", &[], body))
}

/// Repeats `text` up to exactly `len` bytes.
fn filled(text: &str, len: usize) -> Vec<u8> {
    text.bytes().cycle().take(len).collect()
}

fn whole_bodies(criterion: &mut Criterion, engine: &GuardEngine) {
    let mut one_key = filled(JSON, MIB - 22);
    one_key.extend(b" AKIAIOSFODNN7EXAMPLE ");
    let bodies = [
        ("clean_json", filled(JSON, MIB)),
        ("json_with_one_key", one_key),
        // Hostile: many candidates, most of which lead nowhere.
        ("hostile_jwt_chain", filled("eyJaaaaa.", MIB)),
        ("hostile_jwt_starts", filled("eyJ", MIB)),
        ("hostile_keywords", filled("api_key=", MIB)),
        (
            "hostile_spaces",
            filled(&format!("api_key{}", " ".repeat(1_000)), MIB),
        ),
        ("hostile_keys", filled("AKIAIOSFODNN7EXAMPLE ", MIB)),
    ];

    let mut group = criterion.benchmark_group("inspect_1_mib");
    group.throughput(Throughput::Bytes(MIB as u64));
    for (name, body) in &bodies {
        group.bench_function(*name, |bencher| {
            bencher.iter(|| engine.inspect(black_box(&post(body))));
        });
    }
    group.finish();
}

/// The time per byte should not depend on the length of the body.
fn streams(criterion: &mut Criterion, engine: &GuardEngine) {
    let mut group = criterion.benchmark_group("stream_clean_json");
    for (mib, chunk_len) in [(1, 4096), (4, 4096), (4, 64), (4, 65_536)] {
        let body = filled(JSON, mib * MIB);
        group.throughput(Throughput::Bytes(body.len() as u64));
        let id = BenchmarkId::new(format!("{mib}_mib"), format!("{chunk_len}_byte_chunks"));
        group.bench_function(id, |bencher| {
            bencher.iter(|| {
                let mut stream = engine.inspect_stream(&post(b""));
                for chunk in black_box(&body).chunks(chunk_len) {
                    stream.feed(chunk);
                }
                stream.finish()
            });
        });
    }
    group.finish();
}
