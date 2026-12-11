import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:beacle/models/models.dart';
import 'package:beacle/widgets/metric_chart.dart';

/// A MetricChart driven like HistoryPanel drives it: window changes come
/// back through onWindowChanged and are fed straight back in.
class _Host extends StatefulWidget {
  final List<MetricSample> samples;
  final DateTime from0, to0;
  const _Host(this.samples, this.from0, this.to0);

  @override
  State<_Host> createState() => _HostState();
}

class _HostState extends State<_Host> {
  late DateTime from = widget.from0;
  late DateTime to = widget.to0;

  @override
  Widget build(BuildContext context) {
    return MetricChart(
      title: 'CPU',
      samples: widget.samples,
      from: from,
      to: to,
      maxY: 100,
      boundsFirst: widget.from0.subtract(const Duration(days: 2)),
      boundsLast: widget.to0.add(const Duration(days: 2)),
      onWindowChanged: (f, t) => setState(() {
        from = f;
        to = t;
      }),
      series: [
        ChartSeries(
          label: 'CPU',
          color: ChartColors.cpu,
          value: (s) => s.cpu,
          format: (v) => '${v.toStringAsFixed(0)}%',
        ),
      ],
    );
  }

  double get spanHours => to.difference(from).inMicroseconds / 3.6e9;
  double fracAt(DateTime t) =>
      t.difference(from).inMicroseconds / to.difference(from).inMicroseconds;
}

/// Ctrl+wheel zoom must anchor at the cursor like Google Analytics:
/// the moment under the mouse stays under the mouse. It used to zoom
/// around the window centre, so scrolling over the right side of the
/// chart zoomed somewhere else entirely. The zoom step must also scale
/// with the wheel delta: a fixed x0.8 per event turns a trackpad's
/// stream of small deltas into an instant jump to minimum span.
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const width = 800.0;
  const plotLeft = 44.0; // _ChartPainter._leftPad
  final to0 = DateTime(2026, 12, 11, 12);
  final from0 = to0.subtract(const Duration(hours: 24));

  List<MetricSample> samples() => [
        for (var i = 0; i <= 24 * 4; i++)
          MetricSample.fromJson({
            'at':
                from0.add(Duration(minutes: i * 15)).toUtc().toIso8601String(),
            'cpu': 40 + 20 * math.sin(i / 5),
            'mem': 50,
            'disk': 60,
            'load1': 1,
            'rx': 1000,
            'tx': 2000,
            'plugins': <String, double>{},
          }),
      ];

  Future<_HostState> pumpChart(WidgetTester tester) async {
    tester.view.physicalSize = const Size(900, 400);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(MaterialApp(
      home: Scaffold(
        body: SizedBox(
          width: width,
          child: _Host(samples(), from0, to0),
        ),
      ),
    ));
    await tester.pump();
    return tester.state<_HostState>(find.byType(_Host));
  }

  // Global point over the chart at local x, vertically centred on it.
  Offset focalAt(WidgetTester tester, double localX) {
    final topLeft = tester.getTopLeft(find.byType(CustomPaint).first);
    return topLeft + Offset(localX, 60);
  }

  Future<void> ctrlWheel(WidgetTester tester, Offset at, double dy) async {
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendEventToBinding(PointerScrollEvent(
      position: at,
      scrollDelta: Offset(0, dy),
      kind: PointerDeviceKind.mouse,
    ));
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pump();
  }

  testWidgets('Ctrl+wheel keeps the moment under the cursor put',
      (tester) async {
    final host = await pumpChart(tester);
    const localX = 600.0;
    final at = focalAt(tester, localX);
    // Fraction of the plot width under the cursor.
    final frac = (localX - plotLeft) / (width - plotLeft);
    final anchor = from0.add(Duration(
        microseconds: (frac * Duration(hours: 24).inMicroseconds).round()));

    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: at);
    await mouse.moveTo(at);
    await tester.pump();

    // Zoom in two notches, then back out one: anchor must hold throughout.
    await ctrlWheel(tester, at, -120);
    expect(host.fracAt(anchor), closeTo(frac, 0.02),
        reason: 'zoom-in must anchor at the cursor, not the centre');
    await ctrlWheel(tester, at, -120);
    expect(host.fracAt(anchor), closeTo(frac, 0.02));
    await ctrlWheel(tester, at, 120);
    expect(host.fracAt(anchor), closeTo(frac, 0.02),
        reason: 'zoom-out must anchor at the cursor too');

    await mouse.removePointer();
  });

  testWidgets('a small wheel delta zooms a little, not x0.8', (tester) async {
    final host = await pumpChart(tester);
    final at = focalAt(tester, 400);

    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    await mouse.addPointer(location: at);
    await mouse.moveTo(at);
    await tester.pump();

    final before = host.spanHours;
    await ctrlWheel(tester, at, -12); // trackpad-scale tick
    final ratio = host.spanHours / before;
    expect(ratio, inInclusiveRange(0.9, 1.0),
        reason: 'dy=-12 should shave a few percent, got ratio $ratio');

    await mouse.removePointer();
  });
}
