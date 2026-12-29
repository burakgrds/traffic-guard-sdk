//! Sends real HTTP traffic through a guarded local server.

// `clippy.toml` allows these only inside `#[test]` functions, not in helpers.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    convert::Infallible,
    net::SocketAddr,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use bytes::Bytes;
use guard_core::{
    FindingKind, Findings, GuardEngine, GuardError, HttpMessage, Location, Rule, RuleId,
    SecretLeaks, SecurityFinding, Severity,
};
use guard_http::{
    BodyCoverage, Direction, GuardBody, GuardEvent, GuardLayer, SharedEngine, channel, write_jsonl,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Channel, Either, Full};
use hyper::body::Incoming;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use serde_json::Value;
use tokio::{net::TcpListener, sync::mpsc::Receiver, task::JoinSet, time::timeout};
use tower::{Layer, service_fn};

const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

type HttpClient = Client<HttpConnector, Full<Bytes>>;

/// Echoes request bodies. `/endless` sends one chunk and then stalls.
async fn echo(
    request: Request<GuardBody<Incoming>>,
) -> Result<Response<Either<Full<Bytes>, Channel<Bytes>>>, Infallible> {
    if request.uri().path() == "/endless" {
        let (mut sender, body) = Channel::new(1);
        tokio::spawn(async move {
            while sender.send_data(Bytes::from("tick ")).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        return Ok(Response::new(Either::Right(body)));
    }
    let body = request.into_body().collect().await.unwrap().to_bytes();
    Ok(Response::new(Either::Left(Full::new(body))))
}

/// Serves `echo` behind `layer` until the returned set is dropped.
async fn serve(layer: GuardLayer) -> (SocketAddr, JoinSet<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let service = layer.layer(service_fn(echo));
    let mut server = JoinSet::new();
    server.spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let service = TowerToHyperService::new(service.clone());
            connections.spawn(async move {
                let connection = auto::Builder::new(TokioExecutor::new());
                // Fails when a client disconnects, which one test does.
                let _ = connection
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (address, server)
}

fn client() -> HttpClient {
    Client::builder(TokioExecutor::new()).build_http()
}

async fn post(client: &HttpClient, address: SocketAddr, path: &str, body: &str) -> Bytes {
    let request = Request::post(format!("http://{address}{path}"))
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap();
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap().to_bytes()
}

async fn next(events: &mut Receiver<GuardEvent>) -> GuardEvent {
    let event = timeout(Duration::from_secs(5), events.recv()).await;
    event.expect("no event within 5 seconds").unwrap()
}

fn secrets_only() -> GuardEngine {
    GuardEngine::builder()
        .rule(SecretLeaks::new().unwrap())
        .build()
        .unwrap()
}

/// Reports exactly one finding for every message.
struct Always(RuleId);

impl Always {
    fn engine(id: &'static str) -> GuardEngine {
        let rule = Self(RuleId::from_static(id));
        GuardEngine::builder().rule(rule).build().unwrap()
    }
}

impl Rule for Always {
    fn id(&self) -> &RuleId {
        &self.0
    }

    fn inspect(&self, _: &HttpMessage<'_>, findings: &mut Findings) -> Result<(), GuardError> {
        findings.push(SecurityFinding::new(
            self.0.clone(),
            FindingKind::Custom("always".into()),
            Severity::Info,
            Location::Body { span: 0..0 },
        ));
        Ok(())
    }
}

#[tokio::test]
async fn leaks_are_found_in_both_directions() {
    let (handler, mut events) = channel(16);
    let (address, _server) = serve(GuardLayer::new(secrets_only(), handler)).await;

    let body = post(&client(), address, "/", KEY).await;
    assert_eq!(body, KEY);

    let request = next(&mut events).await;
    assert_eq!(request.direction, Direction::Request);
    let response = next(&mut events).await;
    let status = StatusCode::OK;
    assert_eq!(response.direction, Direction::Response { status });
    for event in [request, response] {
        assert!(event.is_complete());
        assert_eq!(event.report.findings().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engine_is_replaced_under_load() {
    const WORKERS: usize = 8;
    static STOP: AtomicBool = AtomicBool::new(false);

    let engine = SharedEngine::new(Always::engine("test.old"));
    let (handler, mut events) = channel(1_000_000);
    let (address, _server) = serve(GuardLayer::new(engine.clone(), handler.clone())).await;

    let client = client();
    let mut workers = JoinSet::new();
    for _ in 0..WORKERS {
        let client = client.clone();
        workers.spawn(async move {
            let mut sent = 0;
            while !STOP.load(Ordering::Relaxed) {
                assert_eq!(post(&client, address, "/", "ping").await, "ping");
                sent += 1;
            }
            sent
        });
    }
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(5)).await;
        engine.replace(Always::engine("test.new"));
        engine.replace(Always::engine("test.old"));
    }
    engine.replace(Always::engine("test.new"));
    STOP.store(true, Ordering::Relaxed);
    let sent: usize = workers.join_all().await.into_iter().sum();
    assert!(sent > WORKERS, "only {sent} requests were sent");

    // No event was lost, and each came from exactly one engine.
    let mut seen = 0;
    while let Ok(event) = events.try_recv() {
        assert_eq!(event.report.findings().len(), 1);
        seen += 1;
    }
    assert_eq!(seen, sent * 2);
    assert_eq!(handler.dropped(), 0);

    post(&client, address, "/", "ping").await;
    let event = next(&mut events).await;
    let rule_id = &event.report.findings()[0].rule_id;
    assert_eq!(rule_id.as_str(), "test.new");
}

#[tokio::test]
async fn full_channel_drops_events_but_not_traffic() {
    let (handler, mut events) = channel(1);
    let (address, _server) = serve(GuardLayer::new(secrets_only(), handler.clone())).await;
    let client = client();

    for _ in 0..50 {
        assert_eq!(post(&client, address, "/", "ping").await, "ping");
    }
    assert_eq!(handler.dropped(), 99); // 100 events, one fits

    next(&mut events).await;
    drop(events);
    post(&client, address, "/", "ping").await;
    assert_eq!(handler.dropped(), 101); // a closed channel counts as well
}

#[test]
fn channel_accepts_any_capacity() {
    drop(channel(0));
    drop(channel(usize::MAX));
}

#[tokio::test]
async fn client_disconnect_is_reported() {
    let (handler, mut events) = channel(16);
    let (address, _server) = serve(GuardLayer::new(secrets_only(), handler)).await;

    let request = Request::get(format!("http://{address}/endless"))
        .body(Full::default())
        .unwrap();
    let mut response = client().request(request).await.unwrap();
    let frame = response.body_mut().frame().await.unwrap().unwrap();
    assert_eq!(frame.into_data().unwrap(), "tick ");
    drop(response);

    assert_eq!(next(&mut events).await.direction, Direction::Request);
    let event = next(&mut events).await;
    assert_eq!(event.coverage, BodyCoverage::Interrupted);
}

#[tokio::test]
async fn jsonl_file_holds_every_event_and_no_secret() {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join("events.jsonl");
    let file = tokio::fs::File::create(&path).await.unwrap();
    let (handler, events) = channel(64);
    let writer = tokio::spawn(write_jsonl(events, file));
    let (address, server) = serve(GuardLayer::new(secrets_only(), handler)).await;

    let target = format!("/users/{KEY}/edit?token=unknown-format");
    post(&client(), address, &target, KEY).await;
    drop(server); // drops the last handler, which ends the writer
    let ended = timeout(Duration::from_secs(5), writer).await;
    ended.expect("writer did not end").unwrap().unwrap();

    let text = tokio::fs::read_to_string(&path).await.unwrap();
    assert!(!text.contains(KEY), "{text}");
    assert!(!text.contains("unknown-format"), "{text}");
    let lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    for line in &lines {
        assert_eq!(line["method"], "POST");
        assert_eq!(line["path"], "/users/…/edit");
        assert_eq!(line["coverage"], "complete");
        assert!(line["timestamp_ms"].as_u64().unwrap() > 1_700_000_000_000);
    }
    assert_eq!(lines[0]["direction"], "request");
    assert_eq!(lines[0]["status"], Value::Null);
    assert_eq!(lines[0]["report"]["findings"].as_array().unwrap().len(), 2);
    assert_eq!(lines[1]["direction"], "response");
    assert_eq!(lines[1]["status"], 200);
    assert_eq!(lines[1]["report"]["findings"][0]["label"], "aws-access-key");
}
