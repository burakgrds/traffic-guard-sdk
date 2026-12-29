use std::{
    fmt,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use http::{Method, Request, Response, Uri};
use http_body::Body;
use pin_project_lite::pin_project;
use tower_layer::Layer;
use tower_service::Service;

use crate::{
    Direction, GuardBody, ReportHandler, SharedEngine,
    observer::{Config, Head},
};

/// The same as the default `max_stream_bytes` of an engine.
const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Adds inspection to a service.
///
/// ```
/// use std::sync::Arc;
/// use guard_core::{GuardEngine, GuardError};
/// use guard_http::{GuardEvent, GuardLayer};
///
/// # fn main() -> Result<(), GuardError> {
/// let engine = Arc::new(GuardEngine::builder().with_default_rules().build()?);
///
/// // An `Arc` lets several layers use one engine.
/// let layer = GuardLayer::new(engine, |event: GuardEvent| println!("{event:?}"))
///     .max_body_bytes(64 * 1024)
///     .without_requests();
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
#[must_use]
pub struct GuardLayer {
    config: Config,
}

impl GuardLayer {
    /// Creates a layer that inspects requests and responses with `engine` and
    /// passes the outcome to `handler`.
    ///
    /// `engine` can be a `GuardEngine`, an `Arc<GuardEngine>` or, to replace it
    /// later, a [`SharedEngine`].
    pub fn new(engine: impl Into<SharedEngine>, handler: impl ReportHandler + 'static) -> Self {
        Self {
            config: Config {
                engine: engine.into(),
                handler: Arc::new(handler),
                max_body_bytes: DEFAULT_MAX_BODY_BYTES,
                requests: true,
                responses: true,
            },
        }
    }

    /// Sets how many bytes of each body are inspected. The default is 16 MiB.
    ///
    /// A body that exceeds the limit is reported at that point. The engine has a
    /// limit of its own,
    /// [`max_stream_bytes`](guard_core::GuardEngineBuilder::max_stream_bytes);
    /// the lower one applies. To inspect more than 16 MiB, raise both.
    ///
    /// Bodies are inspected as they pass through, so the limit bounds the time
    /// spent, not the memory. A frame is inspected in one go: lower the limit if
    /// your service sends large bodies as a single frame.
    pub fn max_body_bytes(mut self, limit: usize) -> Self {
        self.config.max_body_bytes = limit;
        self
    }

    /// Stops inspecting requests.
    pub fn without_requests(mut self) -> Self {
        self.config.requests = false;
        self
    }

    /// Stops inspecting responses.
    pub fn without_responses(mut self) -> Self {
        self.config.responses = false;
        self
    }
}

impl fmt::Debug for GuardLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardLayer")
            .field("engine", &self.config.engine)
            .field("max_body_bytes", &self.config.max_body_bytes)
            .field("requests", &self.config.requests)
            .field("responses", &self.config.responses)
            .finish_non_exhaustive()
    }
}

impl<S> Layer<S> for GuardLayer {
    type Service = GuardService<S>;

    fn layer(&self, inner: S) -> GuardService<S> {
        GuardService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// A service whose traffic is inspected. Created by [`GuardLayer`].
#[derive(Clone)]
pub struct GuardService<S> {
    inner: S,
    config: Config,
}

impl<S: fmt::Debug> fmt::Debug for GuardService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardService")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for GuardService<S>
where
    S: Service<Request<GuardBody<ReqBody>>, Response = Response<ResBody>>,
    ReqBody: Body<Data = Bytes>,
    ResBody: Body<Data = Bytes>,
{
    type Response = Response<GuardBody<ResBody>>;
    type Error = S::Error;
    type Future = ResponseFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let (parts, body) = request.into_parts();
        let origin = self.config.responses.then(|| Origin {
            config: self.config.clone(),
            method: parts.method.clone(),
            uri: parts.uri.clone(),
        });
        let head = self.config.requests.then_some(Head {
            config: &self.config,
            direction: Direction::Request,
            method: &parts.method,
            uri: &parts.uri,
            headers: &parts.headers,
        });

        let body = GuardBody::new(body, head);
        ResponseFuture {
            inner: self.inner.call(Request::from_parts(parts, body)),
            origin,
        }
    }
}

/// The request that a response belongs to.
struct Origin {
    config: Config,
    method: Method,
    uri: Uri,
}

pin_project! {
    /// The future returned by [`GuardService`].
    pub struct ResponseFuture<F> {
        #[pin]
        inner: F,
        origin: Option<Origin>,
    }
}

impl<F, ResBody, E> Future for ResponseFuture<F>
where
    F: Future<Output = Result<Response<ResBody>, E>>,
    ResBody: Body<Data = Bytes>,
{
    type Output = Result<Response<GuardBody<ResBody>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (parts, body) = ready!(this.inner.poll(cx))?.into_parts();
        let origin = this.origin.take();
        let head = origin.as_ref().map(|origin| Head {
            config: &origin.config,
            direction: Direction::Response {
                status: parts.status,
            },
            method: &origin.method,
            uri: &origin.uri,
            headers: &parts.headers,
        });
        let body = GuardBody::new(body, head);
        Poll::Ready(Ok(Response::from_parts(parts, body)))
    }
}

impl<F> fmt::Debug for ResponseFuture<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseFuture").finish_non_exhaustive()
    }
}
