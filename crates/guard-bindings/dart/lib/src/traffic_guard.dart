import 'dart:ffi';
import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated_io.dart'
    show ExternalLibrary;

import 'generated/frb_generated.dart';

/// Loads and unloads the native library.
abstract final class TrafficGuard {
  /// Loads the native library. Call this once, before anything else.
  ///
  /// The library that the build hook bundled is found automatically. Pass
  /// [externalLibrary] only if you built and placed it yourself.
  static Future<void> init({ExternalLibrary? externalLibrary}) =>
      RustLib.init(externalLibrary: externalLibrary ?? _bundledLibrary());

  /// Unloads the native library. Engines must not be used afterwards.
  static void dispose() => RustLib.dispose();
}

/// Returns the bundled library, or `null` where the default lookup by file name
/// finds it.
ExternalLibrary? _bundledLibrary() {
  if (!Platform.isMacOS) return null;
  // Plain Dart programs run the library from a temporary folder that only the
  // Dart runtime knows. Calling into it makes the runtime load it, after which
  // its symbols are visible in the process.
  _contentHash();
  return ExternalLibrary.process(iKnowHowToUseIt: true);
}

@Native<Int32 Function()>(
  symbol: 'frb_get_rust_content_hash',
  assetId: 'package:traffic_guard/src/generated/frb_generated.io.dart',
)
external int _contentHash();
