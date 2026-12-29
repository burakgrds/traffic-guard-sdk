//! Dart bindings for [`guard_core`], built with `flutter_rust_bridge`.
//!
//! [`api`] is what Dart sees. It only converts between types that can cross the
//! language boundary and those of `guard_core`, which knows nothing about it.

pub mod api;

#[allow(
    missing_docs,
    unsafe_code,
    clippy::all,
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used
)]
#[rustfmt::skip]
mod frb_generated;
