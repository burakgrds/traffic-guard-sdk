//! Checks what must hold for every body, however it is divided into chunks.

use std::ops::Range;

use guard_core::{
    GuardEngine, GuardEngineBuilder, HttpMessage, HttpRequest, InspectionReport, Location, Masking,
    SecurityFinding,
};
use proptest::{collection::vec, prelude::*, sample::select};

/// Longer than every secret that [`secret`] generates, with its context.
const OVERLAP: usize = 256;

/// Without a file of past failures: the message has the input already.
fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::with_cases(cases)
    }
}

fn default_rules() -> GuardEngineBuilder {
    GuardEngine::builder().with_default_rules()
}

fn post(body: &[u8]) -> HttpMessage<'_> {
    HttpMessage::Request(HttpRequest::new("POST", "/", &[], body))
}

/// Feeds `body` in chunks of the given sizes, over and over.
fn stream(engine: &GuardEngine, body: &[u8], sizes: &[usize]) -> InspectionReport {
    let mut stream = engine.inspect_stream(&post(b""));
    let mut sizes = sizes.iter().cycle();
    let mut rest = body;
    while !rest.is_empty() {
        let size = sizes
            .next()
            .map_or(rest.len(), |&size| size.min(rest.len()));
        let (chunk, next) = rest.split_at(size);
        stream.feed(chunk);
        rest = next;
    }
    stream.finish()
}

/// Sizes from 0 to 512, at least one of them not 0.
fn chunk_sizes() -> impl Strategy<Value = Vec<usize>> {
    (vec(0..=512_usize, 0..12), 1..=512_usize).prop_map(|(mut sizes, last)| {
        sizes.push(last);
        sizes
    })
}

/// The words before a secret, and the secret.
fn secret() -> impl Strategy<Value = (&'static str, String)> {
    let context = select(vec![
        "",
        "Bearer ",
        "BEARER   ",
        "api_key=",
        "\"apiKey\" : \"",
    ]);
    let value = prop_oneof![
        "AKIA[A-Z0-9]{16}",
        "eyJ[A-Za-z0-9_]{5,30}\\.eyJ[A-Za-z0-9_]{5,30}\\.[A-Za-z0-9_]{0,30}",
        "gh[pousr]_[A-Za-z0-9]{36,60}",
        "github_pat_[A-Za-z0-9_]{22,60}",
        "AIza[A-Za-z0-9_]{35}",
        "xox[abprs]-[A-Za-z0-9]{12,40}",
        "[rs]k_live_[A-Za-z0-9]{16,40}",
        "sk-[A-Za-z]{10,20}[0-9][A-Za-z0-9]{10,20}",
    ];
    (context, value)
}

/// Bytes that are rarely valid UTF-8. The line breaks keep them from becoming
/// part of a secret.
fn noise() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..120).prop_map(|noise| [b"\n", noise.as_slice(), b"\n"].concat())
}

/// A body and the secrets in it, with their positions.
fn body_with_secrets() -> impl Strategy<Value = (Vec<u8>, Vec<(String, Range<usize>)>)> {
    (vec((noise(), secret()), 0..15), noise()).prop_map(|(parts, end)| {
        let mut body = Vec::new();
        let mut secrets = Vec::new();
        for (noise, (context, secret)) in parts {
            body.extend(noise);
            body.extend(context.bytes());
            let start = body.len();
            body.extend(secret.bytes());
            secrets.push((secret, start..body.len()));
        }
        body.extend(end);
        (body, secrets)
    })
}

/// Pieces of secrets in random order: nested, cut off and far too long ones.
fn hostile_body() -> impl Strategy<Value = Vec<u8>> {
    let piece = select(vec![
        "eyJhbGciOi.",
        "eyJzdWIi",
        "eyJ",
        ".",
        "AKIA",
        "IOSFODNN7EXAMPLE",
        "ghp_",
        "github_pat_",
        "AIza",
        "xoxb-",
        "sk_live_",
        "sk-",
        "Bearer",
        "%20",
        "+",
        " ",
        "api_key",
        "access_token",
        "-",
        "_",
        "=",
        ":",
        "\"",
        "'",
        "\n",
        "/",
        "a1",
        "a1b2c3d4e5f6a7b8c9d0",
        "abcdefghijklmnop",
    ]);
    let repeated = (piece, prop_oneof![9 => Just(1_usize), 1 => 2..60_usize]);
    vec(repeated, 0..150).prop_map(|pieces| {
        let pieces = pieces.into_iter().map(|(piece, count)| piece.repeat(count));
        pieces.collect::<String>().into_bytes()
    })
}

fn body_span(finding: &SecurityFinding) -> Option<Range<usize>> {
    match &finding.location {
        Location::Body { span } => Some(span.clone()),
        _ => None,
    }
}

/// Widens `span` to all token characters around it.
///
/// A chain like `eyJa.eyJb.eyJc.eyJd` contains several overlapping JWTs. If it
/// is longer than the overlap, a stream may report others than `inspect` does.
fn surrounding_token(body: &[u8], span: &Range<usize>) -> Range<usize> {
    let is_other =
        |byte: &u8| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    let start = body[..span.start].iter().rposition(is_other);
    let end = body[span.end..].iter().position(is_other);
    start.map_or(0, |last| last + 1)..end.map_or(body.len(), |first| span.end + first)
}

#[test]
fn chunks_do_not_change_the_findings() {
    for overlap in [OVERLAP, 4096] {
        let engine = default_rules().max_overlap_bytes(overlap).build().unwrap();
        proptest!(config(256), |((body, _) in body_with_secrets(), sizes in chunk_sizes())| {
            let whole = engine.inspect(&post(&body));
            let streamed = stream(&engine, &body, &sizes);

            prop_assert_eq!(streamed.findings(), whole.findings());
            prop_assert!(streamed.is_complete());
        });
    }
}

#[test]
fn every_secret_is_found_and_none_is_shown() {
    for (masking, most_shown) in [(Masking::Prefix, 4), (Masking::Full, 0)] {
        let engine = default_rules()
            .max_overlap_bytes(OVERLAP)
            .masking(masking)
            .build()
            .unwrap();
        proptest!(config(256), |((body, secrets) in body_with_secrets(), sizes in chunk_sizes())| {
            for report in [engine.inspect(&post(&body)), stream(&engine, &body, &sizes)] {
                let spans: Vec<_> = report.findings().iter().filter_map(body_span).collect();
                let output = format!("{report:?}");
                for (secret, span) in &secrets {
                    prop_assert!(spans.contains(span), "{} is missing", secret);
                    prop_assert!(!output.contains(&secret[4..]), "{}", output);
                }
                for evidence in report.findings().iter().filter_map(|f| f.evidence.as_ref()) {
                    // At most `abcd…[20 bytes]`.
                    let shown = evidence.as_str().split('…').next().map_or(0, str::len);
                    prop_assert!(shown <= most_shown);
                }
            }
        });
    }
}

#[test]
fn a_secret_is_found_or_the_report_is_incomplete() {
    for overlap in [64, 100, 300] {
        let engine = default_rules().max_overlap_bytes(overlap).build().unwrap();
        proptest!(config(1_000), |(
            body in hostile_body(),
            sizes in chunk_sizes(),
        )| {
            let whole = engine.inspect(&post(&body));
            let streamed = stream(&engine, &body, &sizes);

            if streamed.is_complete() {
                let spans: Vec<_> = streamed.findings().iter().filter_map(body_span).collect();
                for expected in whole.findings().iter().filter_map(body_span) {
                    let token = surrounding_token(&body, &expected);
                    let is_found = spans
                        .iter()
                        .any(|span| span.start < token.end && token.start < span.end);
                    prop_assert!(
                        is_found,
                        "overlap {overlap}: {expected:?} is missing in {:?}",
                        String::from_utf8_lossy(&body),
                    );
                }
            }
        });
    }
}

#[test]
fn arbitrary_bytes_never_panic_and_spans_stay_in_the_body() {
    for overlap in [0, 1, 20, 4096, usize::MAX] {
        let engine = default_rules().max_overlap_bytes(overlap).build().unwrap();
        proptest!(config(256), |(body in vec(any::<u8>(), 0..2_000), sizes in chunk_sizes())| {
            for report in [engine.inspect(&post(&body)), stream(&engine, &body, &sizes)] {
                for span in report.findings().iter().filter_map(body_span) {
                    prop_assert!(body.get(span).is_some());
                }
            }
        });
    }
}

#[test]
fn exceeding_a_limit_makes_the_report_incomplete() {
    for (max_bytes, max_findings) in [(0, 0), (100, 1_000), (1_000, 1), (usize::MAX, 3)] {
        let engine = default_rules()
            .max_stream_bytes(max_bytes)
            .max_findings(max_findings)
            .build()
            .unwrap();
        proptest!(config(256), |((body, secrets) in body_with_secrets(), sizes in chunk_sizes())| {
            let report = stream(&engine, &body, &sizes);

            prop_assert!(report.findings().len() <= max_findings);
            prop_assert_eq!(report.is_body_truncated(), body.len() > max_bytes);
            if body.len() > max_bytes || secrets.len() > max_findings {
                prop_assert!(!report.is_complete());
            }
        });
    }
}
