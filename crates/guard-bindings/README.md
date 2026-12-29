# guard-bindings

Dart bindings for [`guard-core`](../guard-core/README.md), built with
[`flutter_rust_bridge`](https://github.com/fzyzcjy/flutter_rust_bridge).

- `src/api.rs` is the API that Dart sees.
- `dart/` is the Dart package, `traffic_guard`, for Dart and Flutter.
- `dart/hook/build.dart` builds the Rust library whenever an app is built.
- `dart/example/` is a Flutter app for iOS and Android.
- `src/frb_generated.rs` and `dart/lib/src/generated/` are generated. Do not edit
  them.

## Requirements

- Dart 3.10 or Flutter 3.38, the first versions with stable build hooks
- [rustup](https://rustup.rs) on the machine that builds the app, either on the
  `PATH` or at `~/.cargo/bin/rustup`

The first build installs the Rust version and targets listed in
`rust-toolchain.toml`.

## Usage

Add the package by path. It builds the Rust code next to it, so it needs the whole
repository, not just the `dart` folder:

```yaml
dependencies:
  traffic_guard:
    path: ../traffic_guard_sdk/crates/guard-bindings/dart
```

```dart
await TrafficGuard.init(); // once, for example in main()

final engine = GuardEngine.withDefaultRules(maxBodyBytes: 64 * 1024);
final report = await engine.inspectResponse(
  status: 200,
  headers: [Header.text('Content-Type', 'text/html')],
  body: bytes, // Uint8List
);
for (final finding in report.findings) {
  print('${finding.severity.name} ${finding.label} ${finding.evidence}');
}
```

Inspections run on a background thread, so they do not block the UI. Check
`report.isComplete`: an empty list of findings is not enough.

## Limits

- Custom rules can only be written in Rust.
- Messages are copied when they cross from Dart to Rust.
- On Linux and Windows, plain Dart programs must pass `externalLibrary` to
  `TrafficGuard.init`. Neither platform has been tested.

## Development

Run these in `dart/`:

```sh
dart pub get
dart analyze
dart test
```

Run these in `dart/example/`, with a simulator, emulator or device connected:

```sh
flutter run
flutter test integration_test
```

After changing `src/api.rs`, regenerate the bindings in this directory with the
generator version that matches `Cargo.toml`:

```sh
cargo install flutter_rust_bridge_codegen --version 2.13.0 --locked
flutter_rust_bridge_codegen generate
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
