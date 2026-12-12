import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:provider/provider.dart';

import 'package:beacle/models/models.dart';
import 'package:beacle/screens/map/map_screen.dart';
import 'package:beacle/theme.dart';
import 'package:beacle/screens/map/world_geometry.dart';
import 'package:beacle/state/app_state.dart';

/// Regression: wheel zoom used to walk the map sideways. The old pan
/// clamp kept the origin within fitOrigin ± 0.5 * viewport * (r - 1),
/// but zooming at a focal point in the right half moves the origin by
/// |focal - fitOrigin| * (r - 1) — more than the slack — so every wheel
/// tick clipped the camera and the point under the cursor drifted away
/// (mouse over Asia/Europe and scroll: the world slid left instead of
/// zooming there). These tests zoom with the cursor parked over a
/// marker in the right half, then tap the marker's original spot: the
/// card only opens if the marker stayed under the cursor.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const view = Size(1280, 800);
  const railW = 176.0; // expanded rail in map_screen.dart
  final mapSize = Size(view.width - railW, view.height);

  // Screen position (global) of a lat/lon marker in the fitted view.
  Offset fittedPos(double lat, double lon) {
    final rect = Rect.fromPoints(
      WorldGeometry.project(84, -180),
      WorldGeometry.project(-60, 180),
    );
    final scale =
        math.min(mapSize.width / rect.width, mapSize.height / rect.height) *
            0.98;
    final origin =
        Offset(mapSize.width / 2, mapSize.height / 2) - rect.center * scale;
    return origin +
        WorldGeometry.project(lat, lon) * scale +
        const Offset(railW, 0);
  }

  Future<AppState> pumpMap(WidgetTester tester) async {
    tester.view.physicalSize = view;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.runAsync(() => WorldGeometry.load());

    final now = DateTime.now().toUtc().toIso8601String();
    final state = AppState()..connected = true;
    state.vpsList = [
      Vps.fromJson({
        'id': 'sg',
        'name': 'edge-sgp',
        'host': 'edge-sgp',
        'tailscale_name': 'edge-sgp',
        'public_ip': '203.0.113.10',
        'location': 'Singapore',
        'status': 'online',
        'agent_version': '2.2.13',
        'arch': 'amd64',
        'tags': <String>[],
        'latitude': 1.29,
        'longitude': 103.85,
        'last_seen': now,
        'created_at': now,
      }),
    ];
    await tester.pumpWidget(ChangeNotifierProvider<AppState>.value(
      value: state,
      child: const MaterialApp(home: Scaffold(body: MapScreen())),
    ));
    for (var i = 0; i < 10; i++) {
      await tester.pump();
    }
    return state;
  }

  Future<void> wheel(WidgetTester tester, Offset at, Offset delta,
      {int times = 6}) async {
    for (var i = 0; i < times; i++) {
      await tester.sendEventToBinding(PointerScrollEvent(
        position: at,
        scrollDelta: delta,
        kind: PointerDeviceKind.mouse,
      ));
      await tester.pump();
    }
  }

  Future<void> hover(
      WidgetTester tester, TestGesture gesture, Offset at) async {
    await gesture.moveTo(at);
    await tester.pump();
  }

  bool railLit(WidgetTester tester, String label) {
    final container = tester.widget<AnimatedContainer>(
        find.widgetWithText(AnimatedContainer, label));
    final decoration = container.decoration as BoxDecoration?;
    return decoration?.color == BeacleColors.glassHi;
  }

  testWidgets('wheel zoom keeps the point under the cursor put',
      (tester) async {
    final state = await pumpMap(tester);
    final sgp = fittedPos(1.29, 103.85); // right half of the map

    // Sanity: the computed fitted spot really is the marker.
    await tester.tapAt(sgp);
    await tester.pump();
    expect(find.text('edge-sgp'), findsWidgets,
        reason: 'marker should open its card in the fitted view');
    await tester.tap(find.byIcon(Icons.close));
    await tester.pump();

    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: sgp);
    await hover(tester, mouse, sgp);
    await wheel(tester, sgp, const Offset(0, -120));

    await tester.tapAt(sgp);
    await tester.pump();
    expect(find.text('edge-sgp'), findsWidgets,
        reason: 'after zooming in over the marker it must still be '
            'under the cursor, not slid sideways');

    await mouse.removePointer();
    await tester.pumpWidget(const SizedBox());
    state.dispose();
  });

  testWidgets('horizontal-only wheel ticks do not zoom', (tester) async {
    final state = await pumpMap(tester);
    final sgp = fittedPos(1.29, 103.85);
    final atlantic = Offset(railW + 200, 400);

    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: atlantic);
    await hover(tester, mouse, atlantic);
    await wheel(tester, atlantic, const Offset(120, 0), times: 8);

    await tester.tapAt(sgp);
    await tester.pump();
    expect(find.text('edge-sgp'), findsWidgets,
        reason: 'dx-only scroll ticks must not zoom the camera away');

    await mouse.removePointer();
    await tester.pumpWidget(const SizedBox());
    state.dispose();
  });

  testWidgets('manual zoom-out/pan clears the selected continent rail row',
      (tester) async {
    final state = await pumpMap(tester);

    // Fitted world at start: World lit, no continent.
    expect(railLit(tester, 'World'), isTrue);
    expect(railLit(tester, 'Europe'), isFalse);

    // Selecting Europe flies the camera there and lights the row.
    await tester.tap(find.text('Europe'));
    await tester.pumpAndSettle();
    expect(railLit(tester, 'Europe'), isTrue);
    expect(railLit(tester, 'World'), isFalse);

    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    final europeCentre =
        Offset(railW + mapSize.width / 2, mapSize.height / 2);
    await mouse.addPointer(location: europeCentre);
    await hover(tester, mouse, europeCentre);

    // Zooming in inside the continent keeps the row lit.
    await wheel(tester, europeCentre, const Offset(0, -120), times: 3);
    expect(railLit(tester, 'Europe'), isTrue,
        reason: 'zooming in inside Europe must keep its rail row lit');

    // Zooming out past the fit framing clears it; reaching the world
    // floor lights World instead.
    await wheel(tester, europeCentre, const Offset(0, 120), times: 24);
    expect(railLit(tester, 'Europe'), isFalse,
        reason: 'zooming out must clear the stale continent click');
    expect(railLit(tester, 'World'), isTrue,
        reason: 'at the fitted world view the World row lights');
    await mouse.removePointer();
    await tester.pump();

    // Re-select Europe, then pan the centre off it: the row clears again
    // and no preset row lights for the hand-panned framing.
    await tester.tap(find.text('Europe'));
    await tester.pumpAndSettle();
    expect(railLit(tester, 'Europe'), isTrue);
    await tester.dragFrom(europeCentre, const Offset(620, 0));
    await tester.pump();
    expect(railLit(tester, 'Europe'), isFalse,
        reason: 'panning the centre off Europe must clear its rail row');
    expect(railLit(tester, 'World'), isFalse,
        reason: 'a hand-panned custom framing lights no preset row');

    await tester.pumpWidget(const SizedBox());
    state.dispose();
  });
}
