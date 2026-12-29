import 'dart:typed_data';

import 'package:material_ui/material_ui.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:traffic_guard/traffic_guard.dart';
import 'package:traffic_guard_example/main.dart' as app;

/// Runs on a device or simulator: `flutter test integration_test`.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('finds the secret typed into the app', (tester) async {
    await app.main();
    await tester.pumpAndSettle();

    await tester.tap(find.text('Inspect'));
    await tester.pumpAndSettle();
    expect(find.text('4 findings'), findsOneWidget);
    expect(find.text('AKIA…[20 bytes]'), findsOneWidget);

    await tester.enterText(find.byType(TextField), 'nothing to see');
    await tester.tap(find.text('Inspect'));
    await tester.pumpAndSettle();
    expect(find.text('3 findings'), findsOneWidget);

    // The library is loaded, so call it directly for the cases the app
    // does not show.
    expect(
      () => GuardEngine.withDefaultRules(
        secretLeaks: false,
        securityHeaders: false,
      ),
      throwsA(isA<GuardException>()),
    );
    final engine = GuardEngine.withDefaultRules(maxBodyBytes: 4);
    final report = await engine.inspectResponse(
      status: 200,
      headers: [],
      body: Uint8List(5),
    );
    expect(report.isBodyTruncated, isTrue);
  });
}
