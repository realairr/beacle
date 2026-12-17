import 'package:beacle/api/api_client.dart';
import 'package:beacle/models/models.dart';
import 'package:beacle/state/app_state.dart';
import 'package:beacle/widgets/wg_switch.dart';
import 'package:beacle/widgets/add_vps_dialog.dart';
import 'package:beacle/widgets/wg_port_field.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

class _Api extends ApiClient {
  _Api() : super('http://localhost');
  Map? request;
  final migrations = <String, Map>{};
  @override
  Future<dynamic> post(String path, {Object? body, Duration? timeout}) async {
    request = body as Map;
    if (path.endsWith('/migrate')) {
      migrations[path] = request!;
      return <String, dynamic>{'pushed': false};
    }
    throw Exception('stop before install');
  }
}

class _State extends AppState {
  final fake = _Api();
  @override
  ApiClient get api => fake;
  @override
  void onUserAction() {}
}

void main() {
  test('Only a blank port selects the default', () {
    expect(parseWgPort('  '), 0);
    expect(effectiveWgPort(''), 51931);
    for (final value in ['0', '-1', '65536', '123abc', '0x12', '12.5']) {
      expect(parseWgPort(value), isNull);
    }
    for (final n in [1, 30264, 65535]) {
      expect(parseWgPort('$n'), n);
    }
  });
  testWidgets('Add VPS sends only a valid custom WireGuard port',
      (tester) async {
    final state = _State();
    await tester.pumpWidget(ChangeNotifierProvider<AppState>.value(
        value: state,
        child: MaterialApp(
            home: Scaffold(
                body: Builder(
                    builder: (context) => TextButton(
                        onPressed: () => showAddVpsDialog(context),
                        child: const Text('open')))))));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    final fields = find.byType(TextField);
    await tester.enterText(fields.at(1), '192.0.2.1');
    final submit = find.text('Add VPS').last;
    await tester.tap(submit);
    await tester.pumpAndSettle();
    expect(state.fake.request!.containsKey('wg_port'), isFalse);
    await tester.enterText(fields.last, '65536');
    await tester.pump();
    expect(find.text('1–65535'), findsOneWidget);
    await tester.enterText(fields.last, '30264');
    await tester.pump();
    expect(find.textContaining('UDP 30264'), findsWidgets);
    await tester.tap(submit);
    await tester.pumpAndSettle();
    expect(state.fake.request!['wg_port'], 30264);
  });

  testWidgets('Migration keeps the port separate for each server',
      (tester) async {
    final state = _State();
    state.vpsList = [
      for (final id in ['a', 'b'])
        Vps.fromJson({
          'id': id,
          'name': id,
          'status': 'online',
          'public_ip': '192.0.2.1'
        })
    ];
    await tester.pumpWidget(ChangeNotifierProvider<AppState>.value(
        value: state,
        child:
            const MaterialApp(home: Scaffold(body: WireGuardSwitchPanel()))));
    await tester.pumpAndSettle();
    for (final i in [0, 1]) {
      await tester.tap(find.byType(Checkbox).at(i));
      await tester.pumpAndSettle();
    }
    await tester.enterText(find.byType(TextField).first, '65536');
    await tester.pump();
    expect(
        tester
            .widget<FilledButton>(
                find.byWidgetPredicate((w) => w is FilledButton))
            .onPressed,
        isNull);
    await tester.enterText(find.byType(TextField).first, '30264');
    await tester.pump();
    await tester.tap(find.text('Switch 2'));
    await tester.pumpAndSettle();
    expect(state.fake.migrations['/api/vps/a/wireguard/migrate']!['wg_port'],
        30264);
    expect(
        state.fake.migrations['/api/vps/b/wireguard/migrate']!
            .containsKey('wg_port'),
        isFalse);
  });
}
