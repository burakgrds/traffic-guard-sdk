use std::{sync::Arc, time::SystemTime};

use guard_core::{Header, HttpMessage, HttpRequest, HttpResponse, StreamInspector};
use http::{
    HeaderMap, Method, Uri,
    header::{CONTENT_ENCODING, CONTENT_LENGTH},
};
use http_body::Body;

use crate::{BodyCoverage, Direction, GuardEvent, ReportHandler, SharedEngine};

#[derive(Clone)]
pub(crate) struct Config {
    pub(crate) engine: SharedEngine,
    pub(crate) handler: Arc<dyn ReportHandler>,
    pub(crate) max_body_bytes: usize,
    pub(crate) requests: bool,
    pub(crate) responses: bool,
}

/// Everything about a message except its body.
pub(crate) struct Head<'a> {
    pub(crate) config: &'a Config,
    pub(crate) direction: Direction,
    pub(crate) method: &'a Method,
    pub(crate) uri: &'a Uri,
    pub(crate) headers: &'a HeaderMap,
}

impl Head<'_> {
    /// A response to HEAD describes a body but never sends one.
    fn forbids_body(&self) -> bool {
        self.method == Method::HEAD && matches!(self.direction, Direction::Response { .. })
    }

    fn is_encoded(&self) -> bool {
        self.headers
            .get_all(CONTENT_ENCODING)
            .iter()
            .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
            .map(<[u8]>::trim_ascii)
            .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
    }

    fn content_length(&self) -> Option<u64> {
        let value = self.headers.get(CONTENT_LENGTH)?;
        value.to_str().ok()?.parse().ok()
    }

    /// Inspects everything but the body.
    fn inspect(&self) -> Inspection {
        let headers: Vec<Header<'_>> = self
            .headers
            .iter()
            .map(|(name, value)| Header::new(name.as_str(), value.as_bytes()))
            .collect();
        let message = match self.direction {
            Direction::Request => {
                let target = self
                    .uri
                    .path_and_query()
                    .map_or("", |target| target.as_str());
                HttpMessage::Request(HttpRequest::new(
                    self.method.as_str(),
                    target,
                    &headers,
                    b"",
                ))
            }
            Direction::Response { status } => {
                HttpMessage::Response(HttpResponse::new(status.as_u16(), &headers, b""))
            }
        };
        Inspection {
            stream: self.config.engine.current().inspect_stream_shared(&message),
            room: self.config.max_body_bytes,
            handler: Arc::clone(&self.config.handler),
            direction: self.direction,
            method: self.method.clone(),
            uri: self.uri.clone(),
        }
    }
}

/// An inspection that waits for more of the body.
struct Inspection {
    stream: StreamInspector<'static>,
    /// How many more bytes the limit of the layer allows.
    room: usize,
    handler: Arc<dyn ReportHandler>,
    direction: Direction,
    method: Method,
    uri: Uri,
}

impl Inspection {
    fn report(self, coverage: BodyCoverage) {
        let report = self.stream.finish();
        // The engine has a limit of its own, which may be the lower one.
        let coverage = match coverage {
            BodyCoverage::Complete if report.is_body_truncated() => BodyCoverage::Truncated,
            other => other,
        };
        self.handler.handle(GuardEvent {
            time: SystemTime::now(),
            direction: self.direction,
            method: self.method,
            uri: self.uri,
            coverage,
            report,
        });
    }
}

/// Watches one body and reports exactly once, at the latest when dropped.
pub(crate) struct Observer {
    /// `None` once reported, or if this message is not inspected.
    inspection: Option<Box<Inspection>>,
    seen: u64,
    content_length: Option<u64>,
}

impl Observer {
    pub(crate) fn new(head: Option<Head<'_>>, body: &impl Body) -> Self {
        let mut observer = Self {
            inspection: head.as_ref().map(|head| Box::new(head.inspect())),
            seen: 0,
            content_length: head.as_ref().and_then(Head::content_length),
        };
        if let Some(head) = head {
            if head.forbids_body() {
                observer.finish(BodyCoverage::Complete);
            } else {
                observer.finish_if_ended(body);
                if head.is_encoded() {
                    observer.finish(BodyCoverage::Encoded);
                }
            }
        }
        observer
    }

    pub(crate) fn on_data(&mut self, data: &[u8]) {
        // Taken out while scanning: if a custom scanner panics, a half-scanned
        // body must not be reported as complete later.
        let Some(mut inspection) = self.inspection.take() else {
            return;
        };
        self.seen = self.seen.saturating_add(data.len() as u64);
        let kept = data.get(..inspection.room).unwrap_or(data);
        inspection.room -= kept.len();
        inspection.stream.feed(kept);
        if kept.len() < data.len() {
            inspection.report(BodyCoverage::Truncated);
        } else {
            self.inspection = Some(inspection);
        }
    }

    /// Reports if no more data will come.
    ///
    /// Servers stop polling a body once they know it has ended, so waiting for
    /// the final `None` would misreport complete bodies as interrupted.
    pub(crate) fn finish_if_ended(&mut self, body: &impl Body) {
        if body.is_end_stream()
            || body.size_hint().exact() == Some(0)
            || self.content_length == Some(self.seen)
        {
            self.finish(BodyCoverage::Complete);
        }
    }

    pub(crate) fn finish(&mut self, coverage: BodyCoverage) {
        if let Some(inspection) = self.inspection.take() {
            inspection.report(coverage);
        }
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        // A second panic during unwinding would abort the process, and the
        // handler is code we do not control.
        if !std::thread::panicking() {
            self.finish(BodyCoverage::Interrupted);
        }
    }
}
