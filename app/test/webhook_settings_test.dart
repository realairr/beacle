import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';
import 'package:beacle/api/api_client.dart';
import 'package:beacle/l10n/language.dart';
import 'package:beacle/models/models.dart';
import 'package:beacle/screens/settings_screen.dart';
import 'package:beacle/state/app_state.dart';
import 'package:beacle/widgets/themed_app.dart';

class _Api extends ApiClient {
  _Api() : super('');
  List<WebhookTarget> saved = [];
  List<WebhookTarget>? tested;

  @override
  Future<List<TailscaleDevice>> tailscaleDevices() async => [];
  @override
  Future<WgStatus> wireGuardStatus() async => WgStatus.fromJson({});
  @override
  Future<WebhooksConfig> getWebhooks() async => WebhooksConfig.fromJson({
        'primary': {'id': 'a', 'name': 'demo-1'},
        'secondary': {'id': 'b', 'name': 'demo-2'},
        'targets': saved.map((t) => t.toJson()).toList(),
      });
  @override
  Future<String> testWebhooks({List<WebhookTarget>? draft}) async {
    tested = draft;
    return 'demo-1';
  }

  @override
  Future<void> setWebhooks(List<WebhookTarget> targets) async {
    saved = targets;
  }
}

class _State extends AppState {
  final fake = _Api();
  @override
  ApiClient get api => fake;
}

class _BrokenApi extends _Api {
  @override
  Future<WebhooksConfig> getWebhooks() async => WebhooksConfig.fromJson({
        'targets': [
          {'id': 'x', 'kind': 'discord', 'url': 'http://discord.com/x', 'problem': 'discord webhook needs HTTPS'}
        ],
      });
}

class _BrokenState extends AppState {
  final fake = _BrokenApi();
  @override
  ApiClient get api => fake;
}

void main() {
  testWidgets('A saved address nothing is sent to says so until it is edited', (tester) async {
    tester.view.physicalSize = const Size(1024, 880);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(ChangeNotifierProvider<AppState>.value(
      value: _BrokenState()..language = AppLanguage.pl,
      child: const BeacleMaterialApp(home: Scaffold(body: SettingsScreen())),
    ));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Powiadomienia'));
    await tester.pumpAndSettle();
    expect(find.textContaining('discord webhook needs HTTPS'), findsOneWidget);
    await tester.enterText(find.byType(TextFormField).first, 'https://discord.com/x');
    await tester.pumpAndSettle();
    expect(find.textContaining('discord webhook needs HTTPS'), findsNothing);
  });

  testWidgets('Test sends the current draft without saving it', (tester) async {
    tester.view.physicalSize = const Size(1024, 880);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final state = _State()..language = AppLanguage.pl;
    await tester.pumpWidget(ChangeNotifierProvider<AppState>.value(
      value: state,
      child: const BeacleMaterialApp(home: Scaffold(body: SettingsScreen())),
    ));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Powiadomienia'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('ntfy'));
    await tester.pumpAndSettle();
    await tester.enterText(
        find.byType(TextFormField).first, 'https://ntfy.example.org/beacle');
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextFormField).last, 'demo-value');
    await tester.pumpAndSettle();
    expect(
        tester
            .widgetList<EditableText>(find.byType(EditableText))
            .last
            .obscureText,
        isTrue);
    FocusManager.instance.primaryFocus?.unfocus();
    await tester.tap(find.text('Wyślij test'));
    await tester.pumpAndSettle();
    expect(state.fake.saved, isEmpty);
    expect(state.fake.tested!.single.toJson()['ntfy_token'], 'demo-value');
    expect(find.text('Test wysłany przez demo-1.'), findsOneWidget);
    await tester.tap(find.text('Zapisz'));
    await tester.pumpAndSettle();
    expect(state.fake.saved.single.ntfyToken, 'demo-value');
    expect(find.text('Zapisano w panelu.'), findsOneWidget);
    await tester.tap(find.text('Wyślij test'));
    await tester.pumpAndSettle();
    expect(state.fake.tested, isNull);
    await tester.enterText(
        find.byType(TextFormField).first, 'https://other.example.org/topic');
    await tester.pumpAndSettle();
    expect(
        tester
            .widgetList<EditableText>(find.byType(EditableText))
            .last
            .controller
            .text,
        isEmpty);
    await tester.tap(find.text('Wyślij test'));
    await tester.pumpAndSettle();
    expect(state.fake.tested!.single.ntfyToken, isEmpty);
    expect(state.fake.saved.single.ntfyToken, 'demo-value');
    await tester.pumpWidget(const SizedBox());
    await tester.pump(const Duration(minutes: 3));
  });
}
