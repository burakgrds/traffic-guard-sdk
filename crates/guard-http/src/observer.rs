use std::{sync::Arc, time::SystemTime};

use bytes::Bytes;
use guard_core::{Header, HttpMessage, HttpRequest, HttpResponse};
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
pub(crate) struct Head {
    pub(crate) config: Config,
    pub(crate) direction: Direction,
    pub(crate) method: Method,
    pub(crate) uri: Uri,
    pub(crate) headers: HeaderMap,
}

impl Head {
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

    fn inspect(self, body: &[u8], coverage: BodyCoverage) {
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
                    body,
                ))
            }
            Direction::Response { status } => {
                HttpMessage::Response(HttpResponse::new(status.as_u16(), &headers, body))
            }
        };

        let report = self.config.engine.current().inspect(&message);
        // The engine has a limit of its own, which may be the lower one.
        let coverage = match coverage {
            BodyCoverage::Complete if report.is_body_truncated() => BodyCoverage::Truncated,
            other => other,
        };
        self.config.handler.handle(GuardEvent {
            time: SystemTime::now(),
            direction: self.direction,
            method: self.method,
            uri: self.uri,
            coverage,
            report,
        });
    }
}

/// A copy of the beginning of a body.
///
/// A body that arrives in one piece is shared, not copied. Later pieces are
/// copied into one buffer: holding on to many small `Bytes` could keep far more
/// memory alive than the limit allows.
enum Captured {
    Shared(Bytes),
    Joined(Vec<u8>),
}

impl Captured {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Shared(bytes) => bytes,
            Self::Joined(bytes) => bytes,
        }
    }

    fn push(&mut self, data: Bytes) {
        match self {
            Self::Shared(first) if first.is_empty() => *first = data,
            Self::Shared(first) => *self = Self::Joined([&first[..], &data[..]].concat()),
            Self::Joined(bytes) => bytes.extend_from_slice(&data),
        }
    }
}

/// Watches one body and reports exactly once, at the latest when dropped.
pub(crate) struct Observer {
    /// `None` once reported, or if this message is not inspected.
    head: Option<Box<Head>>,
    captured: Captured,
    seen: u64,
    content_length: Option<u64>,
}

impl Observer {
    pub(crate) fn new(head: Option<Head>, body: &impl Body) -> Self {
        let mut observer = Self {
            content_length: head.as_ref().and_then(Head::content_length),
            head: head.map(Box::new),
            captured: Captured::Shared(Bytes::new()),
            seen: 0,
        };
        if let Some(head) = &observer.head {
            if head.forbids_body() {
                observer.finish(BodyCoverage::Complete);
            } else {
                let is_encoded = head.is_encoded();
                observer.finish_if_ended(body);
                if is_encoded {
                    observer.finish(BodyCoverage::Encoded);
                }
            }
        }
        observer
    }

    pub(crate) fn on_data(&mut self, data: &Bytes) {
        let Some(head) = &self.head else {
            return;
        };
        let room = head
            .config
            .max_body_bytes
            .saturating_sub(self.captured.as_slice().len());
        self.seen = self.seen.saturating_add(data.len() as u64);
        if data.len() > room {
            self.captured.push(data.slice(..room));
            self.finish(BodyCoverage::Truncated);
        } else {
            self.captured.push(data.clone());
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
        if let Some(head) = self.head.take() {
            let captured = std::mem::replace(&mut self.captured, Captured::Shared(Bytes::new()));
            head.inspect(captured.as_slice(), coverage);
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
