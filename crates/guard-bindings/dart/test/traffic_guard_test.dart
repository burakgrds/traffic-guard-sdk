import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:traffic_guard/traffic_guard.dart';

const key = 'AKIAIOSFODNN7EXAMPLE';

void main() {
  setUpAll(TrafficGuard.init);
  tearDownAll(TrafficGuard.dispose);

  Uint8List bytes(String text) => utf8.encode(text);

  test('reports secrets and missing headers of a response', () async {
    final engine = GuardEngine.withDefaultRules();
    final report = await engine.inspectResponse(
      status: 200,
      headers: [Header.text('Content-Type', 'text/html')],
      body: bytes('key: $key'),
    );

    expect(report.isComplete, isTrue);
    expect(report.errors, isEmpty);
    expect(report.findings, hasLength(4));

    final missing = report.findings.take(3);
    expect(missing.map((f) => f.kind), everyElement(FindingKind.missingHeader));
    expect(missing.map((f) => f.location.headerName), [
      'X-Content-Type-Options',
      'Strict-Transport-Security',
      'Content-Security-Policy',
    ]);

    expect(
      report.findings.last,
      const SecurityFinding(
        ruleId: 'core.secret-leak',
        kind: FindingKind.secretLeak,
        severity: Severity.high,
        location: Location(kind: LocationKind.body, start: 5, end: 25),
        label: 'aws-access-key',
        evidence: 'AKIA…[20 bytes]',
      ),
    );
  });

  test('locates secrets in a request', () async {
    final engine = GuardEngine.withDefaultRules();
    final report = await engine.inspectRequest(
      method: 'GET',
      target: '/?k=$key',
      headers: [Header.text('X-Debug', key), Header.text('Authorization', key)],
      body: Uint8List(0),
    );

    expect(report.findings.map((f) => f.location), const [
      Location(kind: LocationKind.url, start: 4, end: 24),
      Location(kind: LocationKind.header, headerName: 'X-Debug'),
    ]);
  });

  test('accepts bytes that are not valid text', () async {
    final engine = GuardEngine.withDefaultRules(securityHeaders: false);
    final report = await engine.inspectResponse(
      status: 200,
      headers: [
        Header(name: 'X-Raw', value: Uint8List.fromList([0xff, 0])),
      ],
      body: Uint8List.fromList([0xff, 0xfe, ...bytes(key), 0]),
    );

    final location = report.findings.single.location;
    expect((location.start, location.end), (2, 22));
  });

  test('applies every option', () async {
    final engine = GuardEngine.withDefaultRules(
      checkHsts: false,
      allowedRequestHeaders: ['X-Api-Key'],
      maxBodyBytes: key.length,
      maxFindings: 2,
      masking: Masking.full,
    );

    final request = await engine.inspectRequest(
      method: 'POST',
      target: '/',
      headers: [Header.text('x-api-key', key)],
      body: bytes('$key and more'),
    );
    expect(request.findings.single.evidence, '…[20 bytes]');
    expect(request.isBodyTruncated, isTrue);
    expect(request.isComplete, isFalse);

    final response = await engine.inspectResponse(
      status: 200,
      headers: [Header.text('X-A', key), Header.text('X-B', key)],
      body: Uint8List(0),
    );
    expect(response.findings, hasLength(2));
    expect(response.isFindingsTruncated, isTrue);
    expect(
      response.findings.first.location.headerName,
      'X-Content-Type-Options',
    );
  });

  test('turns configuration errors into exceptions', () {
    expect(
      () => GuardEngine.withDefaultRules(
        secretLeaks: false,
        securityHeaders: false,
      ),
      throwsA(
        isA<GuardException>().having(
          (e) => e.toString(),
          'toString()',
          'GuardException: the engine has no rules',
        ),
      ),
    );
  });

  test('serves many calls at once from one engine', () async {
    final engine = GuardEngine.withDefaultRules(securityHeaders: false);
    final reports = await Future.wait([
      for (var copies = 0; copies < 200; copies++)
        engine.inspectResponse(
          status: 200,
          headers: [],
          body: bytes('$key ' * copies),
        ),
    ]);

    for (final (copies, report) in reports.indexed) {
      expect(report.findings, hasLength(copies));
    }
  });

  test('does not block the isolate', () async {
    final engine = GuardEngine.withDefaultRules(maxBodyBytes: 64 << 20);
    final body = Uint8List(64 << 20)..fillRange(0, 64 << 20, 0x61);

    var finished = false;
    final inspection = engine
        .inspectResponse(status: 200, headers: [], body: body)
        .whenComplete(() => finished = true);
    await Future<void>.delayed(Duration.zero);

    expect(finished, isFalse, reason: 'the event loop ran during the call');
    expect((await inspection).isComplete, isTrue);
  });
}
