import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart' show ScrollCacheExtent;

/// Desktop wheel scrolling with immediate response. Flutter's default is fine
/// for trackpads; this layer only routes nested wheel events to the innermost
/// scroll view (dialogs over lists).
const _scrollSpeed = 1.0;

typedef _SmoothBuilder = Widget Function(
  BuildContext context,
  ScrollController controller,
  ScrollPhysics physics,
);

class _SmoothMouseScroll extends StatefulWidget {
  final Axis axis;
  final _SmoothBuilder builder;
  final ScrollController? controller;

  /// Explicit physics (e.g. NeverScrollableScrollPhysics while a modifier
  /// is held). Null keeps the historical clamping default.
  final ScrollPhysics? physics;

  const _SmoothMouseScroll(
      {required this.axis,
      required this.builder,
      this.controller,
      this.physics});

  @override
  State<_SmoothMouseScroll> createState() => _SmoothMouseScrollState();
}

class _SmoothMouseScrollState extends State<_SmoothMouseScroll> {
  final ScrollController _own = ScrollController();
  ScrollController get _controller => widget.controller ?? _own;

  void _onPointerSignal(PointerSignalEvent event) {
    if (event is! PointerScrollEvent || !_controller.hasClients) return;
    // An explicit physics that refuses user offsets (NeverScrollable)
    // must silence this layer too: the Scrollable inside already
    // declined the event, so registering here would scroll anyway.
    final physics = widget.physics;
    if (physics != null &&
        !physics.shouldAcceptUserOffset(_controller.position)) {
      return;
    }
    GestureBinding.instance.pointerSignalResolver.register(event, (resolved) {
      if (resolved is! PointerScrollEvent) return;
      final position = _controller.position;
      final raw = widget.axis == Axis.vertical
          ? resolved.scrollDelta.dy
          : (resolved.scrollDelta.dx.abs() > resolved.scrollDelta.dy.abs()
              ? resolved.scrollDelta.dx
              : resolved.scrollDelta.dy);
      if (raw == 0) return;
      position.pointerScroll(raw * _scrollSpeed);
    });
  }

  @override
  void dispose() {
    _own.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Listener(
      onPointerSignal: _onPointerSignal,
      child: widget.builder(context, _controller,
          widget.physics ?? const ClampingScrollPhysics()),
    );
  }
}

class SmoothListView extends StatelessWidget {
  final Axis scrollDirection;
  final bool reverse;
  final bool shrinkWrap;
  final EdgeInsetsGeometry? padding;
  final List<Widget>? children;
  final int? itemCount;
  final IndexedWidgetBuilder? itemBuilder;
  final ScrollController? controller;
  final double? itemExtent;

  /// Explicit scroll physics; null keeps the clamping default. Passing
  /// NeverScrollableScrollPhysics locks wheel and drag scrolling.
  final ScrollPhysics? physics;

  const SmoothListView({
    super.key,
    this.scrollDirection = Axis.vertical,
    this.reverse = false,
    this.shrinkWrap = false,
    this.padding,
    this.controller,
    this.itemExtent,
    this.physics,
    this.children = const <Widget>[],
  })  : itemCount = null,
        itemBuilder = null;

  const SmoothListView.builder({
    super.key,
    this.scrollDirection = Axis.vertical,
    this.reverse = false,
    this.shrinkWrap = false,
    this.padding,
    this.controller,
    this.itemExtent,
    this.physics,
    required int this.itemCount,
    required IndexedWidgetBuilder this.itemBuilder,
  }) : children = null;

  @override
  Widget build(BuildContext context) {
    return _SmoothMouseScroll(
      axis: scrollDirection,
      controller: controller,
      physics: physics,
      builder: (context, controller, physics) {
        if (itemBuilder != null) {
          return ListView.builder(
            scrollDirection: scrollDirection,
            reverse: reverse,
            controller: controller,
            physics: physics,
            shrinkWrap: shrinkWrap,
            padding: padding,
            itemExtent: itemExtent,
            scrollCacheExtent: const ScrollCacheExtent.pixels(400),
            itemCount: itemCount,
            itemBuilder: itemBuilder!,
          );
        }
        return ListView(
          scrollDirection: scrollDirection,
          reverse: reverse,
          controller: controller,
          physics: physics,
          shrinkWrap: shrinkWrap,
          padding: padding,
          itemExtent: itemExtent,
          scrollCacheExtent: const ScrollCacheExtent.pixels(400),
          children: children!,
        );
      },
    );
  }
}

class SmoothSingleChildScrollView extends StatelessWidget {
  final Axis scrollDirection;
  final bool reverse;
  final EdgeInsetsGeometry? padding;
  final Widget? child;

  const SmoothSingleChildScrollView({
    super.key,
    this.scrollDirection = Axis.vertical,
    this.reverse = false,
    this.padding,
    this.child,
  });

  @override
  Widget build(BuildContext context) {
    return _SmoothMouseScroll(
      axis: scrollDirection,
      builder: (context, controller, physics) => SingleChildScrollView(
        scrollDirection: scrollDirection,
        reverse: reverse,
        controller: controller,
        physics: physics,
        padding: padding,
        child: child,
      ),
    );
  }
}
