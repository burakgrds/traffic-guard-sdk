//! Drives the middleware through `tower`, without a network.

// `allow-unwrap-in-tests` does not reach helpers outside `#[test]` functions.
#![allow(clippy::unwrap_used)]

use std::{
    convert::Infallible,
    io,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use guard_core::{
    FindingKind, Findings, GuardEngine, GuardError, HttpMessage, Location, Rule, RuleId,
    SecretLeaks,
};
use guard_http::{BodyCoverage, Direction, GuardEvent, GuardLayer, SharedEngine};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Empty, Full, StreamBody, combinators::UnsyncBoxBody};
use tower::{Layer, ServiceExt, service_fn};

const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

type TestBody = UnsyncBoxBody<Bytes, io::Error>;
type Events = Arc<Mutex<Vec<GuardEvent>>>;

fn secrets_only() -> GuardEngine {
    GuardEngine::builder()
        .rule(SecretLeaks::new().unwrap())
        .build()
        .unwrap()
}

fn recording(engine: impl Into<SharedEngine>) -> (GuardLayer, Events) {
    let events = Events::default();
    let sink = Arc::clone(&events);
    let layer = GuardLayer::new(engine, move |event| sink.lock().unwrap().push(event));
    (layer, events)
}

fn full(text: impl Into<Bytes>) -> TestBody {
    Full::new(text.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

/// A body of unknown length that yields `chunks`.
fn chunks(chunks: Vec<Result<&'static str, io::Error>>) -> TestBody {
    frames(
        chunks
            .into_iter()
            .map(|chunk| chunk.map(Bytes::from))
            .collect(),
    )
}

fn frames(chunks: Vec<Result<Bytes, io::Error>>) -> TestBody {
    let frames = chunks.into_iter().map(|chunk| chunk.map(Frame::data));
    StreamBody::new(Iter(frames)).boxed_unsync()
}

/// Minimal `futures::stream::iter`.
struct Iter<I>(I);

impl<I: Iterator + Unpin> futures_core::Stream for Iter<I> {
    type Item = I::Item;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<I::Item>> {
        std::task::Poll::Ready(self.0.next())
    }
}

/// Sends `request` to a service that reads it fully and answers `response`.
async fn exchange(
    layer: &GuardLayer,
    request: Request<TestBody>,
    response: Response<TestBody>,
) -> Response<guard_http::GuardBody<TestBody>> {
    let response = Mutex::new(Some(response));
    let service = layer.layer(service_fn(|request: Request<guard_http::GuardBody<_>>| {
        let response = response.lock().unwrap().take().unwrap();
        async move {
            let _ = request.into_body().collect().await;
            Ok::<_, Infallible>(response)
        }
    }));
    service.oneshot(request).await.unwrap()
}

/// Returns the only event for a response with this body.
async fn response_event(layer: &GuardLayer, events: &Events, body: TestBody) -> GuardEvent {
    let response = exchange(layer, Request::new(full("")), Response::new(body)).await;
    let _ = response.into_body().collect().await;
    let mut events = std::mem::take(&mut *events.lock().unwrap());
    events.retain(|event| event.direction != Direction::Request);
    assert_eq!(events.len(), 1);
    events.remove(0)
}

#[tokio::test]
async fn reports_request_and_response_once_each() {
    let (layer, events) = recording(secrets_only());
    let request = Request::post(format!("http://example.com/a?k={KEY}"))
        .header("X-Debug", KEY)
        .body(full(KEY))
        .unwrap();
    let response = Response::builder()
        .status(StatusCode::CREATED)
        .body(full(format!("key: {KEY}")))
        .unwrap();

    let response = exchange(&layer, request, response).await;
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, format!("key: {KEY}"));

    let events = events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(GuardEvent::is_complete));
    assert!(events.iter().all(|event| event.method == Method::POST));

    assert_eq!(events[0].direction, Direction::Request);
    let locations: Vec<_> = events[0]
        .report
        .findings()
        .iter()
        .map(|f| &f.location)
        .collect();
    assert_eq!(
        locations,
        [
            &Location::Url { span: 5..25 },
            &Location::Header {
                name: "x-debug".to_owned()
            },
            &Location::Body { span: 0..20 },
        ]
    );
    let target = events[0].uri.path_and_query().unwrap().as_str();
    assert_eq!(&target[5..25], KEY);

    let status = StatusCode::CREATED;
    assert_eq!(events[1].direction, Direction::Response { status });
    assert_eq!(events[1].report.findings().len(), 1);
    assert!(!format!("{events:?}").contains(KEY));
}

#[tokio::test]
async fn default_rules_check_response_headers() {
    let engine = GuardEngine::builder().with_default_rules().build().unwrap();
    let (layer, events) = recording(engine);

    let event = response_event(&layer, &events, full("{}")).await;

    let kinds: Vec<_> = event.report.findings().iter().map(|f| &f.kind).collect();
    assert_eq!(kinds, [&FindingKind::MissingHeader; 2]);
}

#[tokio::test]
async fn finds_a_secret_split_across_frames() {
    let (layer, events) = recording(secrets_only());
    let body = chunks(vec![Ok("key: AKIAIOSF"), Ok("ODNN7"), Ok("EXAMPLE.")]);

    let event = response_event(&layer, &events, body).await;

    assert!(event.is_complete());
    let location = &event.report.findings()[0].location;
    assert_eq!(location, &Location::Body { span: 5..25 });
}

#[tokio::test]
async fn frames_are_forwarded_before_the_body_ends() {
    let (layer, events) = recording(secrets_only());
    let body = chunks(vec![Ok("first"), Ok("second")]);
    let response = exchange(&layer, Request::new(full("")), Response::new(body)).await;
    let mut body = response.into_body();

    let frame = body.frame().await.unwrap().unwrap();

    assert_eq!(frame.into_data().unwrap(), "first");
    assert_eq!(events.lock().unwrap().len(), 1, "only the request so far");
}

#[tokio::test]
async fn limit_applies_to_the_inspection_not_to_the_traffic() {
    let (layer, events) = recording(secrets_only());
    let layer = layer.max_body_bytes(KEY.len());

    let event = response_event(&layer, &events, full(KEY)).await;
    assert_eq!(event.coverage, BodyCoverage::Complete);
    assert_eq!(event.report.findings().len(), 1);

    let body = chunks(vec![Ok(KEY), Ok(" and more")]);
    let response = exchange(&layer, Request::new(full("")), Response::new(body)).await;
    let received = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(received, format!("{KEY} and more"));

    let events = events.lock().unwrap();
    let event = events.last().unwrap();
    assert_eq!(event.coverage, BodyCoverage::Truncated);
    assert_eq!(event.report.findings().len(), 1);
    assert!(!event.is_complete());
}

#[tokio::test]
async fn lower_engine_limit_is_reported_as_truncation() {
    let engine = GuardEngine::builder()
        .rule(SecretLeaks::new().unwrap())
        .max_stream_bytes(3)
        .build()
        .unwrap();
    let (layer, events) = recording(engine);

    let event = response_event(&layer, &events, full("four")).await;
    assert_eq!(event.coverage, BodyCoverage::Truncated);
}

#[tokio::test]
async fn failed_body_is_inspected_as_far_as_it_got() {
    let (layer, events) = recording(secrets_only());
    let body = chunks(vec![Ok(KEY), Err(io::Error::other("reset"))]);

    let event = response_event(&layer, &events, body).await;

    assert_eq!(event.coverage, BodyCoverage::Interrupted);
    assert_eq!(event.report.findings().len(), 1);
}

#[tokio::test]
async fn dropped_body_is_reported() {
    let (layer, events) = recording(secrets_only());
    let body = chunks(vec![Ok("one"), Ok("two")]);
    let response = exchange(&layer, Request::new(full("")), Response::new(body)).await;

    let mut body = response.into_body();
    body.frame().await.unwrap().unwrap();
    drop(body);

    let events = events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].coverage, BodyCoverage::Interrupted);
}

#[tokio::test]
async fn body_that_reached_its_content_length_is_complete() {
    let (layer, events) = recording(secrets_only());
    let response = Response::builder()
        .header("Content-Length", "3")
        .body(chunks(vec![Ok("one")]))
        .unwrap();
    let response = exchange(&layer, Request::new(full("")), response).await;

    // Servers stop here instead of polling for the final `None`.
    let mut body = response.into_body();
    body.frame().await.unwrap().unwrap();
    drop(body);

    assert_eq!(events.lock().unwrap()[1].coverage, BodyCoverage::Complete);
}

#[tokio::test]
async fn unread_request_body_is_reported_as_interrupted() {
    let (layer, events) = recording(secrets_only());
    let service = layer.layer(service_fn(|_: Request<_>| async {
        Ok::<_, Infallible>(Response::new(Empty::<Bytes>::new()))
    }));
    service.oneshot(Request::new(full("unread"))).await.unwrap();

    let events = events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].coverage, BodyCoverage::Interrupted);
    assert_eq!(events[1].coverage, BodyCoverage::Complete);
}

#[tokio::test]
async fn compressed_body_is_skipped_but_headers_are_not() {
    for (encoding, expected) in [
        ("gzip", BodyCoverage::Encoded),
        ("identity, BR", BodyCoverage::Encoded),
        ("Identity", BodyCoverage::Complete),
    ] {
        let (layer, events) = recording(secrets_only());
        let response = Response::builder()
            .header("Content-Encoding", encoding)
            .header("X-Debug", KEY)
            .body(full("not really compressed"))
            .unwrap();
        let response = exchange(&layer, Request::new(full("")), response).await;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "not really compressed");

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].coverage, expected, "{encoding}");
        assert_eq!(events[1].report.findings().len(), 1);
    }
}

#[tokio::test]
async fn head_response_is_complete_without_its_body() {
    let (layer, events) = recording(secrets_only());
    let request = Request::head("/").body(full("")).unwrap();
    drop(exchange(&layer, request, Response::new(full("never sent"))).await);

    assert_eq!(events.lock().unwrap()[1].coverage, BodyCoverage::Complete);
}

#[tokio::test]
async fn each_direction_can_be_disabled() {
    let (layer, events) = recording(secrets_only());
    let layer = layer.without_requests();
    drop(exchange(&layer, Request::new(full(KEY)), Response::new(full(""))).await);
    {
        let mut events = events.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_ne!(events[0].direction, Direction::Request);
        events.clear();
    }

    let layer = layer.without_responses();
    drop(exchange(&layer, Request::new(full(KEY)), Response::new(full(KEY))).await);
    assert!(events.lock().unwrap().is_empty());
}

#[tokio::test]
async fn trailers_are_forwarded() {
    let (layer, events) = recording(secrets_only());
    let trailers = HeaderMap::from_iter([(
        http::HeaderName::from_static("x-checksum"),
        http::HeaderValue::from_static("1"),
    )]);
    let frames = [
        Ok::<_, io::Error>(Frame::data(Bytes::from("body"))),
        Ok(Frame::trailers(trailers.clone())),
    ];
    let body = StreamBody::new(Iter(frames.into_iter())).boxed_unsync();
    let response = exchange(&layer, Request::new(full("")), Response::new(body)).await;

    let collected = response.into_body().collect().await.unwrap();

    assert_eq!(collected.trailers(), Some(&trailers));
    assert_eq!(events.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn secrets_beyond_the_first_mebibyte_are_found_and_frames_stay_the_same() {
    const START: usize = 3 * 1024 * 1024 - 7; // crosses two frames of any size below
    let mut body = vec![b'.'; START];
    body.extend(KEY.as_bytes());
    body.extend(b" the end");
    let body = Bytes::from(body);

    for size in [1024, 16 * 1024, 1024 * 1024, body.len()] {
        let (layer, events) = recording(secrets_only());
        let sent: Vec<Bytes> = (0..body.len())
            .step_by(size)
            .map(|start| body.slice(start..body.len().min(start + size)))
            .collect();
        let response = Response::new(frames(sent.iter().cloned().map(Ok).collect()));
        let mut response = exchange(&layer, Request::new(full("")), response).await;

        let mut received = Vec::new();
        while let Some(frame) = response.body_mut().frame().await {
            received.push(frame.unwrap().into_data().unwrap());
        }
        assert!(received == sent, "frames of {size} bytes were changed");
        // The very same memory, not a copy.
        assert!(
            received
                .iter()
                .map(|b| b.as_ptr())
                .eq(sent.iter().map(|b| b.as_ptr()))
        );

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events[1].is_complete(), "{size}");
        let findings = events[1].report.findings();
        assert_eq!(findings.len(), 1, "{size}");
        let span = START..START + KEY.len();
        assert_eq!(findings[0].location, Location::Body { span });
    }
}

#[tokio::test]
async fn both_limits_are_exact_across_frames() {
    let len = KEY.len();
    // (layer limit, engine limit)
    for (layer_limit, engine_limit) in [(len, usize::MAX), (usize::MAX, len)] {
        for (tail, expected) in [("", BodyCoverage::Complete), (" ", BodyCoverage::Truncated)] {
            let engine = GuardEngine::builder()
                .rule(SecretLeaks::new().unwrap())
                .max_stream_bytes(engine_limit)
                .build()
                .unwrap();
            let (layer, events) = recording(engine);
            let layer = layer.max_body_bytes(layer_limit);
            let body = chunks(vec![Ok(&KEY[..8]), Ok(&KEY[8..]), Ok(tail)]);

            let event = response_event(&layer, &events, body).await;

            assert_eq!(event.coverage, expected);
            assert_eq!(event.is_complete(), tail.is_empty());
            assert_eq!(event.report.findings().len(), 1);
        }
    }
}

#[tokio::test]
async fn exceeding_the_limit_reports_before_the_body_ends() {
    let (layer, events) = recording(secrets_only());
    let layer = layer.max_body_bytes(4);
    let body = chunks(vec![Ok("12345"), Ok("more")]);
    let mut response = exchange(&layer, Request::new(full("")), Response::new(body)).await;

    response.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(events.lock().unwrap()[1].coverage, BodyCoverage::Truncated);

    drop(response);
    assert_eq!(events.lock().unwrap().len(), 2, "reported only once");
}

#[tokio::test]
async fn interrupted_body_keeps_findings_from_earlier_frames() {
    for error in [true, false] {
        let (layer, events) = recording(secrets_only());
        let (start, end) = KEY.split_at(8);
        let body = chunks(vec![Ok(start), Ok(end), Err(io::Error::other("reset"))]);
        let mut response = exchange(&layer, Request::new(full("")), Response::new(body)).await;
        for _ in 0..2 {
            response.body_mut().frame().await.unwrap().unwrap();
        }
        if error {
            assert!(response.body_mut().frame().await.unwrap().is_err());
        }
        drop(response);

        let events = events.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].coverage, BodyCoverage::Interrupted);
        assert_eq!(events[1].report.findings().len(), 1);
        assert!(!events[1].is_complete());
    }
}

/// Inspects headers only, or claims to need the body as well.
struct Plain {
    id: RuleId,
    needs_body: bool,
}

impl Plain {
    fn engine(id: &'static str, needs_body: bool) -> GuardEngine {
        let id = RuleId::from_static(id);
        GuardEngine::builder()
            .rule(Self { id, needs_body })
            .build()
            .unwrap()
    }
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

#[tokio::test]
async fn a_rule_that_cannot_see_the_body_makes_the_event_incomplete() {
    for needs_body in [true, false] {
        let (layer, events) = recording(Plain::engine("test.plain", needs_body));

        let event = response_event(&layer, &events, full("text")).await;
        assert_eq!(event.coverage, BodyCoverage::Complete);
        assert_eq!(event.is_complete(), !needs_body);

        let event = response_event(&layer, &events, full("")).await;
        assert!(event.is_complete(), "an empty body has nothing to miss");
    }
}

#[tokio::test]
async fn a_message_finishes_with_the_engine_it_started_with() {
    let engine = SharedEngine::new(secrets_only());
    let (layer, events) = recording(engine.clone());
    let (start, end) = KEY.split_at(8);
    let body = chunks(vec![Ok(start), Ok(end)]);
    let mut response = exchange(&layer, Request::new(full("")), Response::new(body)).await;

    response.body_mut().frame().await.unwrap().unwrap();
    engine.replace(Plain::engine("test.silent", false));
    let _ = response.into_body().collect().await;
    let before = std::mem::take(&mut *events.lock().unwrap());
    assert_eq!(before[1].report.findings().len(), 1);

    let event = response_event(&layer, &events, full(KEY)).await;
    assert!(event.report.findings().is_empty());
}

#[tokio::test]
async fn long_matches_are_inspected_whole_whatever_the_frames() {
    let secret = "a1".repeat(3_000);
    let with_secret = Bytes::from(format!("api_key = \"{secret}\"\n"));
    // Starts like a token, but is none.
    let source_map = Bytes::from(format!(
        "a();\n//# sourceMappingURL=data:application/json;base64,eyJ2ZXJz{}",
        "QUJDabcd0123xyzZ".repeat(2_500)
    ));
    for (body, span) in [(with_secret, Some(11..6_011)), (source_map, None)] {
        for size in [1_400, 16 * 1024, body.len()] {
            let (layer, events) = recording(secrets_only());
            let sent = (0..body.len())
                .step_by(size)
                .map(|start| Ok(body.slice(start..body.len().min(start + size))))
                .collect();

            let event = response_event(&layer, &events, frames(sent)).await;

            assert!(event.is_complete(), "{size}");
            let found: Vec<_> = event
                .report
                .into_findings()
                .into_iter()
                .map(|finding| finding.location)
                .collect();
            let expected = span.clone().map(|span| Location::Body { span });
            assert_eq!(found, Vec::from_iter(expected), "{size}");
        }
    }
}
