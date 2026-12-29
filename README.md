# traffic-guard-sdk

A Rust SDK that finds leaked secrets and missing security headers in HTTP
traffic.

| Crate | Purpose |
|---|---|
| [`guard-core`](crates/guard-core/README.md) | Message model, rules and engine, free of I/O and async runtimes |
| [`guard-http`](crates/guard-http/README.md) | `tower` middleware that inspects live traffic |
| [`guard-bindings`](crates/guard-bindings/README.md) | Dart bindings for `guard-core` |

## Development

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace
cargo test --workspace --all-features
cargo doc --workspace --no-deps --all-features
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
