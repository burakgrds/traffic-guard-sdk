# traffic-guard-sdk

[![CI](https://github.com/burakgrds/traffic-guard-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/burakgrds/traffic-guard-sdk/actions/workflows/ci.yml)
![Rust 1.85+](https://img.shields.io/badge/rust-1.85%2B-orange)
![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

A Rust SDK that finds leaked secrets and missing security headers in HTTP
traffic. Embed it in a server or proxy, or call it from a Flutter app.

- **Leaked secrets:** API keys, JWTs and bearer tokens in URLs, headers and bodies
- **Missing headers:** `Content-Security-Policy`, `Strict-Transport-Security` and
  `X-Content-Type-Options`
- **Masked evidence:** findings show at most the first 4 bytes of a secret
- **Your own rules:** implement the `Rule` trait, and swap rules while traffic flows

<p>
  <img src="docs/images/example-ios.png" width="280" alt="The example app on iOS, listing three missing headers and a masked AWS access key">
  <img src="docs/images/example-android.png" width="280" alt="The example app on Android, showing the same four findings">
</p>

The [example app](crates/guard-bindings/dart/example) runs the same Rust engine on
iOS and Android.

## Usage

The crates are not on crates.io yet, so depend on this repository:

```toml
[dependencies]
guard-core = { git = "https://github.com/burakgrds/traffic-guard-sdk" }
guard-http = { git = "https://github.com/burakgrds/traffic-guard-sdk" }
```

### Inspect one message

```rust
use guard_core::{GuardEngine, GuardError, Header, HttpMessage, HttpResponse};

fn main() -> Result<(), GuardError> {
    let engine = GuardEngine::builder().with_default_rules().build()?;

    let headers = [Header::new("Content-Type", b"text/html")];
    let body = b"<script>const key = 'AKIAIOSFODNN7EXAMPLE';</script>";
    let message = HttpMessage::Response(HttpResponse::new(200, &headers, body));

    for finding in engine.inspect(&message).findings() {
        println!("{:?} {:?}", finding.severity, finding.location);
    }
    Ok(())
}
```

```text
Low Header { name: "X-Content-Type-Options" }
Medium Header { name: "Strict-Transport-Security" }
Medium Header { name: "Content-Security-Policy" }
High Body { span: 21..41 }
```

### Watch live traffic

`GuardLayer` works with axum, hyper and other `tower` services:

```rust
let layer = GuardLayer::new(engine, |event: GuardEvent| {
    for finding in event.report.findings() {
        eprintln!("{} {:?}: {finding:?}", event.method, event.direction);
    }
});
let app = Router::new().route("/", get(handler)).layer(layer);
```

To try it on a server that is already running on port 3000, start the example
proxy and send requests to `http://127.0.0.1:8080`:

```sh
cargo run -p guard-http --example local_proxy -- 127.0.0.1:3000
```

### Call it from Dart

```dart
await TrafficGuard.init();

final engine = GuardEngine.withDefaultRules();
final report = await engine.inspectResponse(
  status: 200,
  headers: [Header.text('Content-Type', 'text/html')],
  body: bytes,
);
```

See [`guard-bindings`](crates/guard-bindings/README.md) for the setup.

## Architecture

```mermaid
flowchart TD
    app["Flutter or Dart app"] --> bindings["guard-bindings<br/>Dart API"]
    server["axum, hyper or tower service"] --> http["guard-http<br/>middleware"]
    http --> outputs["Handler, channel,<br/>JSON lines or tracing"]
    bindings --> core
    http --> core
    subgraph core["guard-core: no I/O, no async runtime"]
        engine["GuardEngine"] --> rules["Built-in and custom rules"]
        rules --> report["InspectionReport"]
    end
```

| Crate | Purpose |
|---|---|
| [`guard-core`](crates/guard-core/README.md) | Message model, rules and engine |
| [`guard-http`](crates/guard-http/README.md) | `tower` middleware that inspects live traffic |
| [`guard-bindings`](crates/guard-bindings/README.md) | Dart and Flutter bindings for `guard-core` |

Design decisions worth knowing:

- **Input is borrowed, findings are owned.** Bodies are inspected without a copy,
  and a finding can outlive the message or move to another thread.
- **The middleware observes and never blocks.** Bodies stream through unchanged
  while a bounded copy is kept for inspection, so a leak is reported after the
  fact.
- **Gaps are reported, not hidden.** Size limits, compressed bodies and failing
  rules all show up in the result. Check `is_complete()` before you trust an empty
  list.
- **Rules are swapped behind an `Arc`.** Running inspections finish with the old
  engine while new ones start with the new one.
- **Production code does not panic by shortcut.** Lints reject `unwrap`, `expect`
  and `panic!` outside tests.

## Limits

Secrets are found by pattern, so unknown formats are missed and some matches are
false alarms. Use it alongside other security checks, not instead of them.

## Development

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo test --workspace --all-features
cargo doc --workspace --no-deps --all-features
```

The Dart checks are described in
[`guard-bindings`](crates/guard-bindings/README.md#development).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
