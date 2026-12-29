use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use tokio::sync::{
    Semaphore,
    mpsc::{self, Receiver, Sender},
};

use crate::{GuardEvent, ReportHandler};

/// Creates a handler that hands events to another task without ever waiting.
///
/// The channel holds up to `capacity` events, at least one. While it is full,
/// new events are dropped and counted, so a slow receiver costs neither latency
/// nor memory.
///
/// The receiver ends once every clone of the handler is gone, including those
/// held by layers and services.
///
/// ```
/// use guard_core::{GuardEngine, GuardError};
/// use guard_http::{GuardLayer, channel};
///
/// # fn main() -> Result<(), GuardError> {
/// let engine = GuardEngine::builder().with_default_rules().build()?;
/// let (handler, mut events) = channel(1024);
/// let layer = GuardLayer::new(engine, handler.clone());
///
/// // In a task of your own:
/// let consume = async move {
///     while let Some(event) = events.recv().await {
///         println!("{event:?}");
///     }
/// };
///
/// assert_eq!(handler.dropped(), 0);
/// # Ok(())
/// # }
/// ```
#[must_use]
pub fn channel(capacity: usize) -> (ChannelHandler, Receiver<GuardEvent>) {
    // tokio panics outside this range.
    let (sender, receiver) = mpsc::channel(capacity.clamp(1, Semaphore::MAX_PERMITS));
    let handler = ChannelHandler {
        sender,
        dropped: Arc::default(),
    };
    (handler, receiver)
}

/// Sends events into a channel. Created by [`channel`].
#[derive(Debug, Clone)]
pub struct ChannelHandler {
    sender: Sender<GuardEvent>,
    dropped: Arc<AtomicU64>,
}

impl ChannelHandler {
    /// Returns how many events were lost because the channel was full or its
    /// receiver was gone. Clones share the count.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl ReportHandler for ChannelHandler {
    fn handle(&self, event: GuardEvent) {
        if self.sender.try_send(event).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}
