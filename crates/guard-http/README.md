# guard-http

`tower` middleware that finds leaked secrets and missing security headers in live
HTTP traffic. It connects [`guard-core`](../guard-core/README.md) to any service
that uses the `http` types, such as one built with axum or hyper.

## Usage

```rust
use guard_core::{GuardEngine, GuardError};
use guard_http::{GuardEvent, GuardLayer};

fn guard() -> Result<GuardLayer, GuardError> {
    let engine = GuardEngine::builder().with_default_rules().build()?;
    Ok(GuardLayer::new(engine, |event: GuardEvent| {
        for finding in event.report.findings() {
            eprintln!("{} {:?}: {finding:?}", event.method, event.direction);
        }
    }))
}
```

Add the layer to your service with `tower::ServiceBuilder` or your framework's
own method, such as `Router::layer` in axum.

## What to know before relying on it

- **It observes, it does not block.** Bodies are forwarded without waiting for the
  inspection, so streaming keeps working and a leak is reported after the fact.
- **Check `event.is_complete()`.** By default only the first 16 MiB of a body are
  inspected. `event.coverage` and `event.report.errors()` tell you what was missed.
- **Each message is reported once**, when its body ends, exceeds the limit or is
  dropped. A leak in a long-lived response is reported only then.
- **Custom rules need a `body_scanner` to see bodies.** Bodies are inspected frame
  by frame and never stored. A rule without one sees only the URL and headers, and
  the report is not complete unless its `needs_body` returns `false`.
- **Very long matches can be cut short.** If one is longer than 64 KiB, the report is
  not complete. The engine's `max_overlap_bytes` sets this length; an open body stores
  up to twice as much.
- **Compressed bodies are skipped.** Place this layer inside your compression
  layer to see the plain body.
- **Handlers must be quick.** They run on the task that serves the traffic.
- **`event.uri` is not masked.** It can contain the very secret that was found.

## Changing rules at run time

Pass a `SharedEngine` to the layer and keep a clone. `engine.replace(new_engine)`
takes effect for the next message without interrupting traffic. Messages already on
their way finish with the engine they started with.

## Feature flags

All are off by default.

| Flag | Adds |
|---|---|
| `channel` | `channel(capacity)`: hands events to another task; drops and counts them when full |
| `jsonl` | `write_jsonl(events, writer)`: writes the events of a channel as JSON lines |
| `tracing` | `TracingHandler`: emits a `tracing` event for every finding |

The `jsonl` and `tracing` outputs mask secrets in the path and leave out the
query. One JSON line looks like this, wrapped here for reading:

```json
{
  "timestamp_ms": 1798531200000,
  "direction": "response",
  "status": 200,
  "method": "GET",
  "path": "/users/…",
  "coverage": "complete",
  "report": { "complete": true, "findings": [] }
}
```

`report` is shortened here; see `guard-core` for all of its fields.

## Example

Forward `http://127.0.0.1:8080` to a server on port 3000 and print what is found:

```sh
cargo run --example local_proxy -- 127.0.0.1:3000
```

## Minimum Rust version

Rust 1.85.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
