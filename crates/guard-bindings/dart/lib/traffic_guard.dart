/// Finds leaked secrets and missing security headers in HTTP messages.
///
/// Call [TrafficGuard.init] once, then create a [GuardEngine].
library;

export 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated_io.dart'
    show ExternalLibrary;

export 'src/generated/api.dart';
export 'src/traffic_guard.dart';
