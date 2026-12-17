import 'package:beacle/models/models.dart';
import 'package:beacle/widgets/cron_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('Edit a system job, retaining its command and user',
      (tester) async {
    final entry = CronEntry.fromJson({
      'source': 'crontab-system',
      'user': 'root',
      'editable': true,
      'minute': '17',
      'hour': '*',
      'day_month': '*',
      'month': '*',
      'day_week': '*',
      'command': 'cd / && run-parts --report /etc/cron.hourly',
    });
    CronEntrySpec? result;
    await tester.pumpWidget(MaterialApp(
        home: Scaffold(
            body: Builder(
                builder: (context) => TextButton(
                    onPressed: () async {
                      result = await showCronEditor(context,
                          existing: entry, vpsName: 'test');
                    },
                    child: const Text('open'))))));
    await tester.tap(find.text('open'));
    await tester.pumpAndSettle();
    expect(find.textContaining('/etc/crontab'), findsOneWidget);
    expect(find.textContaining('root'), findsOneWidget);
    await tester.enterText(find.byType(TextField).first, '60');
    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();
    expect(result, isNull);
    await tester.enterText(find.byType(TextField).first, '25');
    await tester.tap(find.text('Save'));
    await tester.pumpAndSettle();
    expect(result!.minute, '25');
    expect(result!.command, entry.command);
    expect(result!.toJson().containsKey('user'), isFalse);
  });
}
