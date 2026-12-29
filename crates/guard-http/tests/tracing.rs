//! Checks what `TracingHandler` emits.

// `allow-unwrap-in-tests` does not reach helpers outside `#[test]` functions.
#![allow(clippy::unwrap_used)]

use std::{
    convert::Infallible,
    io,
    sync::{Arc, Mutex},
};

use bytes::Bytes;
use guard_core::GuardEngine;
use guard_http::{GuardLayer, TracingHandler};
use http::{Request, Response};
use http_body_util::Full;
use tower::{Layer, ServiceExt, service_fn};
use tracing_subscriber::fmt::MakeWriter;

const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

#[derive(Clone, Default)]
struct Output(Arc<Mutex<Vec<u8>>>);

impl io::Write for Output {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for Output {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}

#[tokio::test]
async fn findings_become_events_without_secrets() {
    let output = Output::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(output.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let engine = GuardEngine::builder().with_default_rules().build().unwrap();
    let service = GuardLayer::new(engine, TracingHandler::new().unwrap()).layer(service_fn(
        |_: Request<_>| async {
            let response = Response::builder()
                .header("Content-Encoding", "gzip")
                .body(Full::new(Bytes::from("compressed")));
            Ok::<_, Infallible>(response.unwrap())
        },
    ));
    let request = Request::get(format!("/users/{KEY}?token=unknown-format"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    drop(service.oneshot(request).await.unwrap());

    let output = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines.len(), 4, "{output}");
    assert!(lines[0].contains("WARN") && lines[0].contains("aws-access-key"));
    assert!(lines[1].contains("INFO") && lines[1].contains("X-Content-Type-Options"));
    assert!(lines[3].contains("DEBUG") && lines[3].contains("Encoded"));
    assert!(lines.iter().all(|line| line.contains("/users/…")));
    assert!(!output.contains(KEY));
    assert!(!output.contains("unknown-format"));
}
