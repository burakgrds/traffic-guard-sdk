import 'package:flutter_rust_bridge_hooks/flutter_rust_bridge_hooks.dart';

/// Builds the Rust library for the platform an app is being built for.
void main(List<String> args) async {
  await build(args, (input, output) async {
    await const FlutterRustBridgeNativeAssetsBuilder(
      assetName: 'src/generated/frb_generated.io.dart',
      cratePath: '..',
    ).run(input: input, output: output);
  });
}
