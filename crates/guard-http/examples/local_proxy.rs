//! A reverse proxy that prints what it finds in the traffic passing through.
//!
//! Run with `cargo run --example local_proxy -- 127.0.0.1:3000` to forward
//! `http://127.0.0.1:8080` to a server on port 3000. For local testing only.

use std::{env, error::Error, io};

use guard_core::{GuardEngine, SecretLeaks, SecurityHeaders};
use guard_http::{GuardBody, GuardEvent, GuardLayer};
use http::{Request, Uri, header, uri::PathAndQuery};
use hyper::body::Incoming;
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
    service::TowerToHyperService,
};
use tokio::net::TcpListener;
use tower::{Layer, service_fn};

/// Headers that describe a single connection and must not be forwarded.
const HOP_BY_HOP: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn print_event(event: GuardEvent) {
    println!(
        "{} {} {:?}, body {:?}",
        event.method,
        event.uri.path(),
        event.direction,
        event.coverage
    );
    for finding in event.report.findings() {
        let label = finding.label.as_deref().unwrap_or("-");
        println!(
            "  {:?} {:?} {label} at {:?}",
            finding.severity, finding.kind, finding.location
        );
    }
}

/// Points a request at the upstream server.
fn redirect<B>(mut request: Request<B>, upstream: &str) -> Result<Request<B>, http::Error> {
    let target = request
        .uri()
        .path_and_query()
        .map_or("/", PathAndQuery::as_str);
    *request.uri_mut() = Uri::builder()
        .scheme("http")
        .authority(upstream)
        .path_and_query(target)
        .build()?;
    for name in HOP_BY_HOP {
        request.headers_mut().remove(name);
    }
    // The client sets the right one from the URI.
    request.headers_mut().remove(header::HOST);
    Ok(request)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let upstream = env::args().nth(1).ok_or("usage: local_proxy <host:port>")?;

    let engine = GuardEngine::builder()
        .rule(SecurityHeaders::new().without_hsts()) // plain HTTP
        .rule(SecretLeaks::new()?)
        .build()?;
    let client = Client::builder(TokioExecutor::new()).build_http::<GuardBody<Incoming>>();
    let forward = service_fn(move |request: Request<GuardBody<Incoming>>| {
        let request = redirect(request, &upstream);
        let client = client.clone();
        async move {
            let mut response = client
                .request(request.map_err(io::Error::other)?)
                .await
                .map_err(io::Error::other)?;
            for name in HOP_BY_HOP {
                response.headers_mut().remove(name);
            }
            Ok::<_, io::Error>(response)
        }
    });
    let service = GuardLayer::new(engine, print_event).layer(forward);

    let listener = TcpListener::bind("127.0.0.1:8080").await?;
    println!("listening on http://{}", listener.local_addr()?);
    loop {
        let (stream, _) = listener.accept().await?;
        let service = TowerToHyperService::new(service.clone());
        tokio::spawn(async move {
            let connection = auto::Builder::new(TokioExecutor::new());
            if let Err(error) = connection
                .serve_connection(TokioIo::new(stream), service)
                .await
            {
                eprintln!("connection failed: {error}");
            }
        });
    }
}
