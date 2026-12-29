# guard-core

Finds leaked secrets and missing security headers in HTTP messages.

`guard-core` is the core of `traffic-guard-sdk`. It performs no I/O and needs no
async runtime, so you can embed it in a server, a proxy, a CLI or a test suite.

- **Leaked secrets:** API keys, JWTs and bearer tokens in the URL, headers and body
- **Missing headers:** `Content-Security-Policy`, `Strict-Transport-Security` and
  `X-Content-Type-Options`
- **Your own checks:** implement the `Rule` trait

## Usage

```rust
use guard_core::{GuardEngine, GuardError, Header, HttpMessage, HttpResponse};

fn main() -> Result<(), GuardError> {
    let engine = GuardEngine::builder().with_default_rules().build()?;

    let headers = [Header::new("Content-Type", b"text/html")];
    let body = b"const key = 'AKIAIOSFODNN7EXAMPLE';";
    let message = HttpMessage::Response(HttpResponse::new(200, &headers, body));

    let report = engine.inspect(&message);
    assert_eq!(report.findings().len(), 4); // three headers and one key
    Ok(())
}
```

Build the engine once and share it: it is `Send + Sync`.

If the body arrives in chunks, inspect it without storing it:

```rust
use guard_core::{GuardEngine, GuardError, HttpMessage, HttpResponse};

fn main() -> Result<(), GuardError> {
    let engine = GuardEngine::builder().with_default_rules().build()?;
    let head = HttpMessage::Response(HttpResponse::new(200, &[], b""));

    let mut stream = engine.inspect_stream(&head);
    stream.feed(b"const key = 'AKIAIOSF");
    stream.feed(b"ODNN7EXAMPLE';");

    let report = stream.finish();
    assert_eq!(report.findings().len(), 3); // two headers and one key
    Ok(())
}
```

## What to know before relying on it

- **Check `report.is_complete()`.** Only the first 1 MiB of a body is inspected by
  default, or 16 MiB of a stream, and a rule can fail. An empty list of findings
  is not enough.
- **Decompress bodies first.** Compressed or encoded content is not decoded.
- **Secrets are found by pattern.** Unknown formats are missed, and some matches
  are false alarms.
- **Evidence is masked.** Findings show at most the first 4 bytes of a secret. Use
  `Masking::Full` to hide those too.

## Feature flags

| Flag | Default | Effect |
|---|---|---|
| `serde` | off | Implements `Serialize` for findings and reports |

A serialized finding looks like this:

```json
{
  "rule_id": "core.secret-leak",
  "kind": "secret_leak",
  "severity": "high",
  "location": { "type": "body", "start": 13, "end": 33 },
  "label": "aws-access-key",
  "evidence": "AKIA…[20 bytes]"
}
```

## Examples

```sh
cargo run --example basic
cargo run --example custom_rule
cargo run --example json_report --features serde
```

## Minimum Rust version

Rust 1.85.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
