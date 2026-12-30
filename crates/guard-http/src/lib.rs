//! `tower` middleware that runs [`guard_core`] over live HTTP traffic.
//!
//! [`GuardLayer`] wraps any service that speaks [`http`] types, such as one
//! built with axum or hyper. It only observes: bodies are forwarded
//! without waiting for the inspection, so a report can reveal a leak but not
//! stop it.
//!
//! # Example
//!
//! ```
//! use bytes::Bytes;
//! use guard_core::GuardEngine;
//! use guard_http::{GuardEvent, GuardLayer};
//! use http::{Request, Response};
//! use http_body_util::{BodyExt, Full};
//! use tower::{Layer, ServiceExt, service_fn};
//!
//! # #[tokio::main]
//! # async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let engine = GuardEngine::builder().with_default_rules().build()?;
//! let layer = GuardLayer::new(engine, |event: GuardEvent| {
//!     for finding in event.report.findings() {
//!         eprintln!("{} {:?}: {finding:?}", event.method, event.direction);
//!     }
//! });
//!
//! let service = layer.layer(service_fn(|_request| async {
//!     Ok::<_, std::convert::Infallible>(Response::new(Full::from("hello")))
//! }));
//!
//! let response = service.oneshot(Request::new(Full::<Bytes>::default())).await?;
//! assert_eq!(response.into_body().collect().await?.to_bytes(), "hello");
//! # Ok(())
//! # }
//! ```
//!
//! # When the handler runs
//!
//! Each request and each response produces one [`GuardEvent`]. It is created
//! when the body ends, when it exceeds the limit, or when it is dropped early.
//! Bodies are inspected frame by frame, without storing them. Inspection and
//! handler run on the task that polls the body, so a handler should return
//! quickly and must not block.
//!
//! No event is created for a response if the service returns an error.
//!
//! # What is not inspected
//!
//! - Compressed bodies, reported as [`BodyCoverage::Encoded`]. Place this layer
//!   inside a compression layer to see the plain body.
//! - Bodies, by a custom [`Rule`](guard_core::Rule) without a
//!   [`body_scanner`](guard_core::Rule::body_scanner). Unless its
//!   [`needs_body`](guard_core::Rule::needs_body) returns `false`, reports about
//!   messages with a body are not complete.
//! - All of a match longer than 64 KiB, if it crosses frames. The report is then
//!   not complete. To change the length, set
//!   [`max_overlap_bytes`](guard_core::GuardEngineBuilder::max_overlap_bytes);
//!   an open body stores up to twice as much.
//! - Trailers, and traffic after a protocol upgrade such as WebSocket.
//! - The scheme and authority of a URI. [`Url`](guard_core::Location::Url) spans
//!   are offsets into [`Uri::path_and_query`](http::Uri::path_and_query).
//!
//! # Changing rules at run time
//!
//! Give the layer a [`SharedEngine`] and call [`SharedEngine::replace`].
//!
//! # Feature flags
//!
//! All are off by default.
//!
//! - `channel`: `channel` and `ChannelHandler` move events to another task over
//!   a bounded tokio channel.
//! - `jsonl`: `write_jsonl` writes the events of a channel as JSON lines.
//! - `tracing`: `TracingHandler` emits a `tracing` event for every finding.

mod body;
#[cfg(feature = "channel")]
mod channel;
mod event;
#[cfg(feature = "jsonl")]
mod jsonl;
mod layer;
#[cfg(any(feature = "jsonl", feature = "tracing"))]
mod mask;
mod observer;
mod shared;
#[cfg(feature = "tracing")]
mod trace;

pub use body::GuardBody;
#[cfg(feature = "channel")]
pub use channel::{ChannelHandler, channel};
pub use event::{BodyCoverage, Direction, GuardEvent, ReportHandler};
#[cfg(feature = "jsonl")]
pub use jsonl::write_jsonl;
pub use layer::{GuardLayer, GuardService, ResponseFuture};
pub use shared::SharedEngine;
#[cfg(feature = "tracing")]
pub use trace::TracingHandler;

// Compiles and runs the examples in the README.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
