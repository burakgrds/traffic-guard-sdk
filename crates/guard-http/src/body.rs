use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;

use crate::{
    BodyCoverage,
    observer::{Head, Observer},
};

pin_project! {
    /// A body that forwards every frame unchanged while keeping a copy for
    /// inspection.
    ///
    /// [`GuardService`](crate::GuardService) creates it; you only see it in
    /// type signatures.
    pub struct GuardBody<B> {
        #[pin]
        inner: B,
        observer: Observer,
    }
}

impl<B: Body> GuardBody<B> {
    /// Wraps `inner`, without inspecting it if `head` is `None`.
    pub(crate) fn new(inner: B, head: Option<Head>) -> Self {
        let observer = Observer::new(head, &inner);
        Self { inner, observer }
    }
}

impl<B> Body for GuardBody<B>
where
    B: Body<Data = Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let mut this = self.project();
        let frame = ready!(this.inner.as_mut().poll_frame(cx));
        match &frame {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    this.observer.on_data(data);
                }
                this.observer.finish_if_ended(&*this.inner);
            }
            Some(Err(_)) => this.observer.finish(BodyCoverage::Interrupted),
            None => this.observer.finish(BodyCoverage::Complete),
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl<B> std::fmt::Debug for GuardBody<B> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardBody").finish_non_exhaustive()
    }
}
