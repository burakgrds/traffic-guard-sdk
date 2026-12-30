//! Exercises `StreamInspector` through the public API.

use std::sync::{Arc, Mutex};

use guard_core::{
    BodyFindingDraft, BodyFindingSink, BodyScanner, FindingKind, Findings, GuardEngine,
    GuardEngineBuilder, GuardError, Header, HttpMessage, HttpRequest, HttpResponse,
    InspectionReport, Location, Masking, OverlapRequirement, Rule, RuleId, Severity,
    StreamInspector,
};

const KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
const HEAD: HttpMessage<'_> = HttpMessage::Request(HttpRequest::new("POST", "/", &[], b""));

fn post(body: &[u8]) -> HttpMessage<'_> {
    HttpMessage::Request(HttpRequest::new("POST", "/", &[], body))
}

fn secrets() -> GuardEngineBuilder {
    GuardEngine::builder().with_default_rules()
}

fn stream<'c>(
    engine: &GuardEngine,
    chunks: impl IntoIterator<Item = &'c [u8]>,
) -> InspectionReport {
    let mut stream = engine.inspect_stream(&HEAD);
    for chunk in chunks {
        stream.feed(chunk);
    }
    stream.finish()
}

fn assert_same(streamed: &InspectionReport, whole: &InspectionReport, context: &str) {
    assert_eq!(streamed.findings(), whole.findings(), "{context}");
    assert_eq!(streamed.is_complete(), whole.is_complete(), "{context}");
}

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

/// Reports every occurrence of a word that is not preceded by a letter.
struct WordScanner {
    id: RuleId,
    word: &'static [u8],
    requirement: OverlapRequirement,
    windows: Arc<Mutex<Vec<Vec<u8>>>>,
    fails: bool,
}

impl WordScanner {
    fn new(id: &'static str, word: &'static [u8], requirement: OverlapRequirement) -> Self {
        Self {
            id: RuleId::from_static(id),
            word,
            requirement,
            windows: Arc::default(),
            fails: false,
        }
    }
}

impl BodyScanner for WordScanner {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn overlap_requirement(&self) -> OverlapRequirement {
        self.requirement
    }

    fn scan_window(&self, window: &[u8], sink: &mut BodyFindingSink<'_>) -> Result<(), GuardError> {
        if let Ok(mut windows) = self.windows.lock() {
            windows.push(window.to_vec());
        }
        for (start, bytes) in window.windows(self.word.len()).enumerate() {
            let is_start = start == 0 || !window[start - 1].is_ascii_alphabetic();
            if bytes == self.word && is_start {
                let kind = FindingKind::Custom("word".into());
                let draft = BodyFindingDraft::new(kind, Severity::Info);
                sink.record(start..start + bytes.len(), draft);
            }
        }
        if self.fails {
            return Err(GuardError::Rule {
                rule_id: self.id.clone(),
                source: "broken".into(),
            });
        }
        Ok(())
    }
}

#[test]
fn every_split_gives_the_result_of_the_whole_body() {
    // The last two only look like secrets, because of the byte next to them.
    let body = format!(
        "{KEY} Bearer {JWT} api_key = 'abcdef1234567890' X{KEY} {KEY}X Bearer abcdef1234567890"
    );
    let body = body.as_bytes();
    let engine = secrets().max_overlap_bytes(80).build().unwrap();
    let whole = engine.inspect(&post(body));
    assert_eq!(whole.findings().len(), 4);

    for first in 0..=body.len() {
        for second in first..=body.len() {
            let chunks = [&body[..first], &body[first..second], &body[second..]];
            assert_same(
                &stream(&engine, chunks),
                &whole,
                &format!("{first} {second}"),
            );
        }
    }
    for size in 1..=body.len() {
        assert_same(
            &stream(&engine, body.chunks(size)),
            &whole,
            &format!("{size}"),
        );
    }
}

#[test]
fn random_bodies_and_chunks_give_the_result_of_the_whole_body() {
    let samples = [
        KEY.to_owned(),
        JWT.to_owned(),
        format!("Bearer {JWT}"),
        "bearer abcdef1234567890==".to_owned(),
        "\"apiKey\" : \"abcdef1234567890".to_owned(),
        format!("api_key={KEY}"),
        format!("ghp_{}", "a1".repeat(18)),
        format!("github_pat_{}", "a1".repeat(20)),
        format!("AIza{}", "a".repeat(35)),
        format!("xoxb-{}", "12345-abcde"),
        format!("sk_live_{}", "a1".repeat(12)),
        format!("sk-{}", "a1".repeat(12)),
    ];
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut found = 0;
    for overlap in [100, 128, 4096] {
        let engine = secrets().max_overlap_bytes(overlap).build().unwrap();
        for round in 0..400 {
            let mut body = Vec::new();
            for _ in 0..random.below(30) {
                body.extend_from_slice(samples[random.below(samples.len())].as_bytes());
                for _ in 0..=random.below(120) {
                    // Mostly invalid UTF-8.
                    body.push(random.below(256) as u8);
                }
            }
            let whole = engine.inspect(&post(&body));
            found += whole.findings().len();

            let mut streamed = engine.inspect_stream(&HEAD);
            let mut rest = body.as_slice();
            let largest = [2, 40, 513, 3_000][round % 4];
            while !rest.is_empty() {
                let (chunk, next) = rest.split_at(random.below(largest).min(rest.len()));
                streamed.feed(chunk);
                rest = next;
            }
            let context = format!("overlap {overlap}, round {round}");
            assert_same(&streamed.finish(), &whole, &context);
        }
    }
    assert!(found > 10_000, "only {found} secrets were generated");
}

#[test]
fn arbitrary_settings_and_chunks_never_panic() {
    let mut random = Random(0x1234_5678_9ABC_DEF1);
    let body = format!("{KEY} é Bearer {JWT}\u{1F511} ").repeat(20);
    for overlap in [64, 65, 127, usize::MAX] {
        for limit in [0, 1, 500, usize::MAX] {
            for findings in [0, 1, 1_000] {
                let engine = secrets()
                    .max_overlap_bytes(overlap)
                    .max_stream_bytes(limit)
                    .max_findings(findings)
                    .build()
                    .unwrap();
                let size = 1 + random.below(300);
                let report = stream(&engine, body.as_bytes().chunks(size));
                assert_eq!(report.is_body_truncated(), limit < body.len());
                assert!(report.findings().len() <= findings);
                assert!(!format!("{report:?}").contains("IOSFODNN7"));
            }
        }
    }
}

#[test]
fn a_secret_longer_than_the_overlap_is_reported_as_incomplete() {
    let engine = secrets().max_overlap_bytes(100).build().unwrap();
    let body = format!("key ghp_{} end", "a1".repeat(500));
    for size in [1, 50, 101, 150, 400] {
        let report = stream(&engine, body.as_bytes().chunks(size));
        assert_eq!(report.findings().len(), 1, "{size}");
        assert!(!report.is_complete(), "{size}");
        assert_eq!(report.errors().len(), 1, "{size}");
    }
    // The only chunk contains all of it.
    let report = stream(&engine, [body.as_bytes()]);
    assert!(report.is_complete());
    assert_eq!(
        report.findings()[0].location,
        Location::Body { span: 4..1_008 }
    );
}

#[test]
fn a_secret_that_never_fits_in_a_window_makes_the_report_incomplete() {
    let engine = secrets().max_overlap_bytes(100).build().unwrap();
    let padding = " ".repeat(500);
    for body in [
        format!("k eyJhbGciOiJ9.eyJ{}.c2ln end", "a1".repeat(500)),
        format!("Bearer {padding}abcdef1234567890"),
        format!("api_key = {padding}abcdef1234567890"),
    ] {
        for size in [1, 50, 90] {
            let report = stream(&engine, body.as_bytes().chunks(size));
            assert!(!report.is_complete(), "{size}: {body}");
        }
    }
}

#[test]
fn long_harmless_text_is_complete() {
    let engine = secrets().max_overlap_bytes(100).build().unwrap();
    for text in ["a", "aGVsbG8+/", " ", "word ", "\n", "\"eyJhIjoxfQ\", "] {
        let body = text.repeat(1_000);
        let report = stream(&engine, body.as_bytes().chunks(37));
        assert!(report.is_complete(), "{text}");
        assert!(report.findings().is_empty(), "{text}");
    }
}

#[test]
fn stream_limit_is_exact() {
    let report = |limit| {
        let engine = secrets().max_stream_bytes(limit).build().unwrap();
        stream(&engine, KEY.as_bytes().chunks(7))
    };
    assert!(report(20).is_complete());
    assert_eq!(report(20).findings().len(), 1);

    assert!(report(19).findings().is_empty());
    assert!(report(19).is_body_truncated());
    assert!(!report(19).is_complete());
}

#[test]
fn findings_limit_and_masking_apply() {
    let engine = secrets()
        .max_findings(3)
        .masking(Masking::Full)
        .build()
        .unwrap();
    let body = format!("{KEY} ").repeat(1_000);

    let report = stream(&engine, body.as_bytes().chunks(64));

    assert!(report.is_findings_truncated());
    assert!(!report.is_complete());
    let evidence: Vec<_> = report
        .findings()
        .iter()
        .filter_map(|f| f.evidence.as_ref().map(ToString::to_string))
        .collect();
    assert_eq!(evidence, ["…[20 bytes]"; 3]);
}

#[test]
fn head_is_inspected_once_and_findings_are_grouped_by_rule() {
    let word = WordScanner::new("test.word", b"word", OverlapRequirement::MaxBytes(5));
    let engine = GuardEngine::builder()
        .with_default_rules()
        .body_scanner(word)
        .build()
        .unwrap();
    let headers = [Header::new("X-Debug", KEY.as_bytes())];
    let body = format!("word {KEY} word {KEY} ").repeat(100);
    let head = HttpMessage::Response(HttpResponse::new(200, &headers, b""));
    let whole = HttpMessage::Response(HttpResponse::new(200, &headers, body.as_bytes()));

    let mut stream = engine.inspect_stream(&head);
    for chunk in body.as_bytes().chunks(1_000) {
        stream.feed(chunk);
    }

    assert_same(&stream.finish(), &engine.inspect(&whole), "");
}

#[test]
fn body_of_the_head_is_the_first_chunk() {
    let engine = secrets().build().unwrap();
    let (first, second) = KEY.split_at(9);

    let mut stream = engine.inspect_stream(&post(first.as_bytes()));
    stream.feed(second.as_bytes());

    let report = stream.finish();
    assert_eq!(
        report.findings()[0].location,
        Location::Body { span: 0..20 }
    );
}

#[test]
fn an_empty_body_is_scanned_like_a_whole_one() {
    for requirement in [OverlapRequirement::None, OverlapRequirement::Unbounded] {
        let scanner = WordScanner::new("test.word", b"word", requirement);
        let windows = scanner.windows.clone();
        let engine = GuardEngine::builder()
            .body_scanner(scanner)
            .build()
            .unwrap();

        assert!(stream(&engine, [&b""[..], b""]).is_complete());
        assert_eq!(*windows.lock().unwrap(), [b""]);
    }
}

#[test]
fn bounded_scanner_sees_the_byte_before_a_match() {
    let scanner = WordScanner::new("test.word", b"word", OverlapRequirement::MaxBytes(5));
    let engine = GuardEngine::builder()
        .body_scanner(scanner)
        .build()
        .unwrap();
    let body = b"word sword word xword word";
    let whole = engine.inspect(&post(body));
    assert_eq!(whole.findings().len(), 3);

    for size in 1..=body.len() {
        assert_same(
            &stream(&engine, body.chunks(size)),
            &whole,
            &format!("{size}"),
        );
    }
}

#[test]
fn scanner_without_overlap_gets_the_chunks_as_they_are() {
    let scanner = WordScanner::new("test.word", b"word", OverlapRequirement::None);
    let windows = scanner.windows.clone();
    let engine = secrets().body_scanner(scanner).build().unwrap();

    let report = stream(&engine, [&b"a word"[..], b"", b"wo", b"rd word"]);

    assert_eq!(
        *windows.lock().unwrap(),
        [&b"a word"[..], b"wo", b"rd word"]
    );
    let spans: Vec<_> = report.findings().iter().map(|f| &f.location).collect();
    assert_eq!(
        spans,
        [
            &Location::Body { span: 2..6 },
            &Location::Body { span: 11..15 }
        ]
    );
    assert!(report.is_complete());
}

#[test]
fn a_scanner_that_always_fails_is_listed_once() {
    let mut scanner = WordScanner::new("test.word", b"word", OverlapRequirement::MaxBytes(5));
    scanner.fails = true;
    let engine = GuardEngine::builder()
        .body_scanner(scanner)
        .build()
        .unwrap();

    let report = stream(&engine, b"a word ".repeat(100).chunks(10));

    assert_eq!(report.errors().len(), 1);
    assert_eq!(report.findings().len(), 100);
    assert!(!report.is_complete());
}

#[test]
fn tiny_chunks_do_not_multiply_the_work() {
    let scanner = WordScanner::new("test.word", b"word", OverlapRequirement::Unbounded);
    let windows = scanner.windows.clone();
    let engine = GuardEngine::builder()
        .body_scanner(scanner)
        .max_overlap_bytes(100)
        .build()
        .unwrap();
    let body = vec![b' '; 10_000];
    for size in [1, 10, 101, 202, 5_000] {
        windows.lock().unwrap().clear();
        assert!(stream(&engine, body.chunks(size)).is_complete());
        let scanned: usize = windows.lock().unwrap().iter().map(Vec::len).sum();
        assert!(scanned <= 2 * body.len() + 201, "{size}: {scanned}");
    }
}

#[test]
fn debug_hides_the_buffer() {
    fn assert_send_sync<T: Send + Sync>(_: &T) {}

    let engine = secrets().build().unwrap();
    let mut stream: StreamInspector<'_> = engine.inspect_stream(&HEAD);
    stream.feed(KEY.as_bytes());
    assert_send_sync(&stream);

    let output = format!("{stream:?}");
    assert!(output.contains("buffer_len: 20"), "{output}");

    // The masking of the engine is applied only when the stream ends.
    stream.feed(&[b' '; 140_000]);
    let output = format!("{stream:?}");
    assert!(output.contains("findings_len: 1"), "{output}");
    assert!(!output.contains("AKIA"), "{output}");
    assert!(!output.contains("65, 75, 73"), "{output}");
}

#[test]
fn a_token_in_an_assignment_is_reported_once_wherever_it_is_cut() {
    let engine = secrets().max_overlap_bytes(100).build().unwrap();
    let body = format!("{:200}\"access_token\": \"{JWT}\"{:200}", "", "");
    let whole = engine.inspect(&post(body.as_bytes()));
    assert_eq!(whole.findings()[0].label.as_deref(), Some("jwt"));
    for cut in 0..=body.len() {
        let (first, second) = body.as_bytes().split_at(cut);
        assert_same(&stream(&engine, [first, second]), &whole, &format!("{cut}"));
    }
}

#[test]
fn a_secret_whose_first_digit_comes_late_is_not_missed_silently() {
    let engine = secrets().max_overlap_bytes(100).build().unwrap();
    let letters = "a".repeat(500);
    for prefix in ["sk-", "Bearer ", "bearer+", "bearer%20", "api_key="] {
        let body = format!("{prefix}{letters}1");
        let report = stream(&engine, body.as_bytes().chunks(50));
        assert!(!report.is_complete(), "{prefix}");
    }
}

#[test]
fn a_false_match_at_the_start_of_a_window_does_not_hide_a_real_one() {
    let engine = secrets().max_overlap_bytes(64).build().unwrap();
    // The first `xoxb-` is part of a word, the second is not.
    let body = format!("{:100}wordxoxb-xoxb-{}.", "", "a".repeat(60));
    assert_eq!(engine.inspect(&post(body.as_bytes())).findings().len(), 1);
    for size in 1..=body.len() {
        let report = stream(&engine, body.as_bytes().chunks(size));
        assert!(
            !report.is_complete() || report.findings().len() == 1,
            "{size}"
        );
    }
}

/// Finds `<<` up to the next `>>`, however far away it is.
struct Quoted {
    id: RuleId,
    literals: &'static [&'static [u8]],
}

impl BodyScanner for Quoted {
    fn id(&self) -> &RuleId {
        &self.id
    }

    fn overlap_requirement(&self) -> OverlapRequirement {
        OverlapRequirement::Unbounded
    }

    fn prefilter_literals(&self) -> &'static [&'static [u8]] {
        self.literals
    }

    fn scan_window(&self, window: &[u8], sink: &mut BodyFindingSink<'_>) -> Result<(), GuardError> {
        let find = |from: usize, mark: &[u8]| {
            let position = window[from..].windows(2).position(|bytes| bytes == mark);
            position.map(|position| from + position)
        };
        let mut from = 0;
        while let Some(start) = find(from, b"<<") {
            let Some(end) = find(start + 2, b">>") else {
                sink.record_partial(start);
                break;
            };
            from = end + 2;
            let draft = BodyFindingDraft::new(FindingKind::SecretLeak, Severity::High);
            sink.record(start..from, draft);
        }
        Ok(())
    }
}

#[test]
fn a_long_match_is_not_missed_silently_wherever_its_literal_is() {
    let literals: [&'static [&'static [u8]]; 3] = [&[], &[b"<<"], &[b">>"]];
    for literals in literals {
        let id = RuleId::from_static("test.quoted");
        let engine = GuardEngine::builder()
            .body_scanner(Quoted { id, literals })
            .max_overlap_bytes(100)
            .build()
            .unwrap();
        for (len, is_short) in [(20, true), (500, false)] {
            let body = format!("{:150}<<{}>>{:400}", "", "a".repeat(len), "");
            let whole = engine.inspect(&post(body.as_bytes()));
            assert_eq!(whole.findings().len(), 1);
            for size in [1, 50, 99, 100, 101, 201] {
                let report = stream(&engine, body.as_bytes().chunks(size));
                assert_eq!(report.is_complete(), is_short, "{literals:?} {len} {size}");
                if is_short {
                    assert_eq!(report.findings(), whole.findings());
                }
            }
        }
    }
}

#[test]
fn an_overlap_that_is_too_small_is_refused() {
    let build = |requirement, limit| {
        GuardEngine::builder()
            .body_scanner(WordScanner::new("test.word", b"word", requirement))
            .max_overlap_bytes(limit)
            .build()
    };
    for (requirement, smallest) in [
        (OverlapRequirement::None, 0),
        (OverlapRequirement::MaxBytes(5), 5),
        (OverlapRequirement::MaxBytes(7_000), 7_000),
        (OverlapRequirement::Unbounded, 64),
    ] {
        assert!(build(requirement, smallest).is_ok(), "{requirement:?}");
        if smallest == 0 {
            continue;
        }
        let error = build(requirement, smallest - 1).unwrap_err();
        assert!(
            matches!(
                &error,
                GuardError::OverlapTooSmall { rule_id, needed, limit }
                    if rule_id.as_str() == "test.word"
                        && *needed == smallest
                        && *limit == smallest - 1
            ),
            "{error:?}"
        );
    }
    assert!(secrets().max_overlap_bytes(63).build().is_err());
}

#[test]
fn a_rule_that_cannot_see_the_body_makes_the_report_incomplete() {
    struct Plain {
        id: RuleId,
        needs_body: bool,
    }

    impl Rule for Plain {
        fn id(&self) -> &RuleId {
            &self.id
        }

        fn inspect(&self, _: &HttpMessage<'_>, _: &mut Findings) -> Result<(), GuardError> {
            Ok(())
        }

        fn needs_body(&self) -> bool {
            self.needs_body
        }
    }

    for needs_body in [true, false] {
        let id = RuleId::from_static("test.plain");
        let engine = secrets().rule(Plain { id, needs_body }).build().unwrap();
        assert!(engine.inspect(&post(b"text")).is_complete());
        // There is nothing to miss in an empty body.
        assert!(stream(&engine, [&b""[..]]).is_complete());

        let report = stream(&engine, [&b"te"[..], b"xt"]);
        assert_eq!(report.is_complete(), !needs_body);
        assert_eq!(report.errors().len(), usize::from(needs_body));
    }
}

#[test]
fn a_shared_stream_outlives_the_last_handle_to_its_engine() {
    let engine = std::sync::Arc::new(secrets().build().unwrap());
    let body = format!("key = {KEY};");
    let whole = engine.inspect(&post(body.as_bytes()));

    let mut stream = engine.inspect_stream_shared(&HEAD);
    drop(engine);
    let report = std::thread::spawn(move || {
        for chunk in body.as_bytes().chunks(7) {
            stream.feed(chunk);
        }
        stream.finish()
    })
    .join()
    .unwrap();

    assert_eq!(whole.findings().len(), 1);
    assert_same(&report, &whole, "shared");
}
