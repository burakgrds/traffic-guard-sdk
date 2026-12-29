use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use guard_core::InspectionReport;
use serde::Serialize;
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::mpsc::Receiver,
};

use crate::{BodyCoverage, Direction, GuardEvent, mask::PathMasker};

/// Events are written together until a batch reaches this size.
const BATCH_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
struct Line<'a> {
    timestamp_ms: u64,
    direction: &'static str,
    status: Option<u16>,
    method: &'a str,
    path: String,
    coverage: &'static str,
    report: &'a InspectionReport,
}

impl<'a> Line<'a> {
    fn new(event: &'a GuardEvent, masker: &PathMasker) -> Self {
        let (direction, status) = match event.direction {
            Direction::Request => ("request", None),
            Direction::Response { status } => ("response", Some(status.as_u16())),
        };
        Self {
            timestamp_ms: unix_millis(event.time),
            direction,
            status,
            method: event.method.as_str(),
            path: masker.mask(event),
            coverage: match event.coverage {
                BodyCoverage::Complete => "complete",
                BodyCoverage::Truncated => "truncated",
                BodyCoverage::Interrupted => "interrupted",
                BodyCoverage::Encoded => "encoded",
            },
            report: &event.report,
        }
    }
}

fn unix_millis(time: SystemTime) -> u64 {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
}

/// Writes every event as one line of JSON until the channel ends.
///
/// Secrets in the path are masked and the query is left out, because a secret
/// in an unknown format would otherwise stay in the file.
///
/// Run it in a task of your own. To stop it, drop every clone of the
/// [`ChannelHandler`](crate::ChannelHandler); the events still in the channel
/// are written first.
///
/// ```no_run
/// use guard_core::GuardEngine;
/// use guard_http::{GuardLayer, channel, write_jsonl};
/// use tokio::fs::OpenOptions;
///
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let engine = GuardEngine::builder().with_default_rules().build()?;
/// let (handler, events) = channel(1024);
/// let layer = GuardLayer::new(engine, handler);
///
/// let file = OpenOptions::new().create(true).append(true).open("guard.jsonl").await?;
/// let writer = tokio::spawn(write_jsonl(events, file));
///
/// // Serve traffic through `layer`, then drop it to end the writer.
/// drop(layer);
/// writer.await??;
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns the first error of `writer`. Events sent after that are counted as
/// [dropped](crate::ChannelHandler::dropped).
pub async fn write_jsonl<W>(mut events: Receiver<GuardEvent>, mut writer: W) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let masker = PathMasker::new().map_err(io::Error::other)?;
    let mut batch = Vec::new();
    while let Some(event) = events.recv().await {
        let mut next = Some(event);
        while let Some(event) = next {
            serde_json::to_writer(&mut batch, &Line::new(&event, &masker))?;
            batch.push(b'\n');
            next = if batch.len() < BATCH_BYTES {
                events.try_recv().ok()
            } else {
                None
            };
        }
        writer.write_all(&batch).await?;
        writer.flush().await?;
        batch.clear();
    }
    Ok(())
}
