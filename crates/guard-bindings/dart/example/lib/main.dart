import 'dart:convert';

import 'package:material_ui/material_ui.dart';
import 'package:traffic_guard/traffic_guard.dart';

const sampleBody = '<script>\n  const key = "AKIAIOSFODNN7EXAMPLE";\n</script>';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await TrafficGuard.init();
  runApp(const ExampleApp());
}

class ExampleApp extends StatelessWidget {
  const ExampleApp({super.key});

  @override
  Widget build(BuildContext context) {
    ThemeData theme(Brightness brightness) => ThemeData(
      colorScheme: ColorScheme.fromSeed(
        seedColor: Colors.teal,
        brightness: brightness,
      ),
    );
    return MaterialApp(
      title: 'Traffic Guard',
      debugShowCheckedModeBanner: false,
      theme: theme(Brightness.light),
      darkTheme: theme(Brightness.dark),
      home: const InspectPage(),
    );
  }
}

class InspectPage extends StatefulWidget {
  const InspectPage({super.key});

  @override
  State<InspectPage> createState() => _InspectPageState();
}

class _InspectPageState extends State<InspectPage> {
  final _engine = GuardEngine.withDefaultRules();
  final _body = TextEditingController(text: sampleBody);
  InspectionReport? _report;

  @override
  void dispose() {
    _body.dispose();
    super.dispose();
  }

  Future<void> _inspect() async {
    FocusScope.of(context).unfocus();
    final report = await _engine.inspectResponse(
      status: 200,
      headers: [Header.text('Content-Type', 'text/html')],
      body: utf8.encode(_body.text),
    );
    if (mounted) setState(() => _report = report);
  }

  @override
  Widget build(BuildContext context) {
    final report = _report;
    return Scaffold(
      appBar: AppBar(title: const Text('Traffic Guard')),
      body: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            TextField(
              controller: _body,
              minLines: 4,
              maxLines: 8,
              autocorrect: false,
              decoration: const InputDecoration(
                labelText: 'HTML response body',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            FilledButton(onPressed: _inspect, child: const Text('Inspect')),
            const SizedBox(height: 16),
            if (report != null) ...[
              Text(
                '${report.findings.length} findings'
                '${report.isComplete ? '' : ' (incomplete)'}',
                style: Theme.of(context).textTheme.titleMedium,
              ),
              for (final finding in report.findings) FindingTile(finding),
            ],
          ],
        ),
      ),
    );
  }
}

class FindingTile extends StatelessWidget {
  const FindingTile(this.finding, {super.key});

  final SecurityFinding finding;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final isSerious = finding.severity.index >= Severity.high.index;
    final (title, detail) = switch (finding.kind) {
      FindingKind.missingHeader => (
        finding.location.headerName ?? 'Header',
        'Missing header',
      ),
      _ => (finding.label ?? finding.ruleId, finding.evidence ?? ''),
    };
    return ListTile(
      contentPadding: EdgeInsets.zero,
      leading: Icon(
        isSerious ? Icons.error : Icons.info_outline,
        color: isSerious ? colors.error : colors.primary,
      ),
      title: Text(title),
      subtitle: Text(detail),
      trailing: Text(finding.severity.name),
    );
  }
}
