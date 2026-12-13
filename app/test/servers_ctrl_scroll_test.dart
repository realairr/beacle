import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

import 'package:beacle/models/models.dart';
import 'package:beacle/screens/servers_screen.dart';
import 'package:beacle/state/app_state.dart';

/// Regression: holding Ctrl to zoom a chart with the wheel used to scroll
/// the page whenever the cursor missed the chart. In the Servers tab a
/// Ctrl+wheel must therefore never move either pane; releasing Ctrl
/// restores ordinary scrolling. (Chart zoom itself is covered by
/// metric_chart_test.dart and is untouched.)
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const view = Size(1400, 420);

  Map<String, dynamic> vpsJson(int i, String now) => {
        'id': 'v$i',
        'name': 'srv-$i',
        'host': '100.64.0.$i',
        'tailscale_name': 'srv-$i',
        'public_ip': '',
        'location': '',
        'status': 'online',
        'agent_version': '2.2.14',
        'arch': 'amd64',
        'tags': <String>[],
        'latitude': 52.0 + i,
        'longitude': 21.0 + i,
        'last_seen': now,
        'created_at': now,
      };

  Future<void> wheel(WidgetTester tester, Offset at, double dy,
      {int times = 1}) async {
    for (var i = 0; i < times; i++) {
      await tester.sendEventToBinding(PointerScrollEvent(
        position: at,
        scrollDelta: Offset(0, dy),
        kind: PointerDeviceKind.mouse,
      ));
      await tester.pump();
    }
  }

  testWidgets('Ctrl held locks scrolling in both Servers panes',
      (tester) async {
    tester.view.physicalSize = view;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);

    final now = DateTime.now().toUtc().toIso8601String();
    final state = AppState()..connected = true;
    state.vpsList = [
      for (var i = 0; i < 20; i++) Vps.fromJson(vpsJson(i, now))
    ];
    state.snapshots['v0'] = VpsSnapshot.fromJson({
      'vps': vpsJson(0, now),
      'metrics': {
        'hostname': 'srv-0',
        'os': 'Linux',
        'kernel': '6.8',
        'arch': 'x86_64',
        'cpu_model': 'TestCPU',
        'cpu_percent': 10,
        'mem_percent': 20,
        'mem_percent_cached': 25,
        'load1': 0.1,
        'load5': 0.1,
        'load15': 0.1,
        'cpu_cores': 4,
        'mem_total_bytes': 8000000000,
        'mem_used_bytes': 1600000000,
        'mem_cached_bytes': 400000000,
        'mem_used_cached_bytes': 2000000000,
        'swap_total': 0,
        'swap_used': 0,
        'uptime_seconds': 3600,
        'cpu_per_core': [10, 10, 10, 10],
        // Enough rows to overflow the 420px-tall test window.
        'disks': [
          for (var i = 0; i < 20; i++)
            {
              'mount': '/d$i',
              'filesystem': 'ext4',
              'total_bytes': 1000000000,
              'used_bytes': 500000000,
              'used_percent': 50,
            }
        ],
        'network': <dynamic>[],
        'plugins': <String, double>{},
      },
      'updated': now,
    });
    // Keep the async update/history fetches out of this scroll test.
    state.pluginHidden = {'server.history', 'server.updates'};

    await tester.pumpWidget(ChangeNotifierProvider<AppState>.value(
      value: state,
      child: const MaterialApp(home: Scaffold(body: ServersScreen())),
    ));
    for (var i = 0; i < 6; i++) {
      await tester.pump();
    }

    // Re-fetch positions after every Ctrl toggle: switching the physics
    // type makes Scrollable replace its ScrollPosition object (carrying
    // the offset over), so a cached position goes stale.
    List<ScrollPosition> positions() => tester
        .stateList<ScrollableState>(find.byType(Scrollable))
        .map((s) => s.position)
        .toList();
    ScrollPosition leftPos() => positions()[0];
    ScrollPosition detailPos() => positions()[1];

    expect(positions().length, 2,
        reason: 'expected the server list and the detail pane scrollables');
    expect(leftPos().maxScrollExtent, greaterThan(0));
    expect(detailPos().maxScrollExtent, greaterThan(0));

    const leftPoint = Offset(110, 250);
    const detailPoint = Offset(900, 250);

    // Without Ctrl both panes scroll normally.
    await wheel(tester, detailPoint, 100);
    await wheel(tester, leftPoint, 100);
    expect(detailPos().pixels, greaterThan(0),
        reason: 'plain wheel must scroll detail');
    expect(leftPos().pixels, greaterThan(0),
        reason: 'plain wheel must scroll the list');

    // With Ctrl held, wheel (in either direction, over either pane) must
    // not move anything: it belongs to the chart zoom.
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.pump();
    final leftBefore = leftPos().pixels;
    final detailBefore = detailPos().pixels;
    await wheel(tester, detailPoint, -100, times: 2);
    await wheel(tester, detailPoint, 100, times: 2);
    await wheel(tester, leftPoint, 100, times: 2);
    await wheel(tester, leftPoint, -100, times: 2);
    expect(detailPos().pixels, closeTo(detailBefore, 0.001),
        reason: 'Ctrl+wheel missing the chart must not scroll the detail pane');
    expect(leftPos().pixels, closeTo(leftBefore, 0.001),
        reason: 'Ctrl+wheel must not scroll the server list');

    // Releasing Ctrl restores scrolling.
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pump();
    await wheel(tester, detailPoint, 100);
    expect(detailPos().pixels, greaterThan(detailBefore),
        reason: 'scrolling must work again after Ctrl is released');
    await wheel(tester, leftPoint, 100);
    expect(leftPos().pixels, greaterThan(leftBefore),
        reason: 'list scrolling must work again after Ctrl is released');

    await tester.pumpWidget(const SizedBox());
    state.dispose();
  });
}
