# traffic_guard_example

A Flutter app that inspects an HTML response body with `traffic_guard` and lists
what it finds.

```sh
flutter run
flutter test integration_test
```

Both need a simulator, emulator or device, and [rustup](https://rustup.rs) on this
machine. The first build also compiles the Rust library, so it takes longer.
