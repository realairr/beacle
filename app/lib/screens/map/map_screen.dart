import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../l10n/strings.dart';
import '../../models/models.dart';
import '../../state/app_state.dart';
import '../../theme.dart';
import '../../widgets/common.dart';
import '../shell.dart';
import 'world_geometry.dart';

/// Aesthetic infrastructure map with a free camera: drag to pan, mouse
/// wheel (or pinch, +/- buttons) to zoom, continent rail to fly to a
/// region. The rail is a fixed column beside the map (never over it) and
/// can collapse to a narrow strip. Selecting a continent only moves the
/// camera — markers are culled by the viewport, never by the selection,
/// so every server on screen stays lit. Map clicks open VPS cards.
class MapScreen extends StatefulWidget {
  const MapScreen({super.key});

  @override
  State<MapScreen> createState() => _MapScreenState();
}

class _Marker {
  _Marker(this.vps, this.world, this.continent);
  final Vps vps;
  final Offset world;
  final String continent;
}

class _ClusterItem {
  final _Marker marker;
  final Offset position;
  const _ClusterItem(this.marker, this.position);
}

class _Cluster {
  final Offset center;
  final List<_ClusterItem> items;
  final double radius;

  const _Cluster({
    required this.center,
    required this.items,
    required this.radius,
  });
}

List<_Cluster> _buildClusters(List<_Marker> markers, _Camera camera,
    {double clusterDistance = 15.0}) {
  if (markers.isEmpty) return const [];

  final groups = <List<_Marker>>[];
  final groupPositions = <Offset>[];

  for (final m in markers) {
    final screenPos = m.world * camera.scale + camera.origin;
    int targetGroup = -1;

    for (var i = 0; i < groups.length; i++) {
      final gPos = groupPositions[i];
      final isSameCoord =
          (m.world - groups[i].first.world).distanceSquared < 0.001;
      final isNearOnScreen = (screenPos - gPos).distance <= clusterDistance;
      if (isSameCoord || isNearOnScreen) {
        targetGroup = i;
        break;
      }
    }

    if (targetGroup >= 0) {
      groups[targetGroup].add(m);
    } else {
      groups.add([m]);
      groupPositions.add(screenPos);
    }
  }

  final clusters = <_Cluster>[];

  for (var i = 0; i < groups.length; i++) {
    final list = groups[i];
    final center = groupPositions[i];

    if (list.length == 1) {
      clusters.add(_Cluster(
        center: center,
        radius: 0,
        items: [_ClusterItem(list.first, center)],
      ));
    } else {
      final count = list.length;
      // Tight orbit: the ring hugs the dots instead of swallowing the
      // geography around them (at world fit it used to rope in whole
      // neighbouring countries). Dot size itself is unchanged.
      final radius = count == 2
          ? 10.0
          : count == 3
              ? 12.0
              : count == 4
                  ? 13.0
                  : (8.0 + count * 1.6).clamp(11.0, 26.0);

      final items = <_ClusterItem>[];
      for (var j = 0; j < count; j++) {
        final angle = -math.pi / 2 + (j * 2 * math.pi / count);
        final pos =
            center + Offset(radius * math.cos(angle), radius * math.sin(angle));
        items.add(_ClusterItem(list[j], pos));
      }

      clusters.add(_Cluster(
        center: center,
        radius: radius,
        items: items,
      ));
    }
  }

  return clusters;
}

class _ContinentDef {
  const _ContinentDef(
      this.name, this.minLat, this.maxLat, this.minLon, this.maxLon);
  final String name;
  final double minLat, maxLat, minLon, maxLon;

  Rect get worldRect {
    final tl = WorldGeometry.project(maxLat, minLon);
    final br = WorldGeometry.project(minLat, maxLon);
    return Rect.fromPoints(tl, br);
  }
}

/// Display order matches the product brief.
const _continents = <_ContinentDef>[
  _ContinentDef('Europe', 35, 72, -25, 45),
  _ContinentDef('North America', 15, 75, -170, -50),
  _ContinentDef('Asia', -10, 55, 60, 180),
  _ContinentDef('South America', -55, 15, -85, -30),
  _ContinentDef('Africa', -35, 38, -20, 55),
  _ContinentDef('Oceania', -50, 0, 110, 180),
];

String _continentFor(Vps v) {
  final lat = v.latitude;
  final lon = v.longitude;
  if (lat == 0 && lon == 0) return 'Unknown';
  for (final c in _continents) {
    if (lat >= c.minLat &&
        lat <= c.maxLat &&
        lon >= c.minLon &&
        lon <= c.maxLon) {
      return c.name;
    }
  }
  // Soft fallbacks for edge cases
  if (lat >= -10 && lat <= 55 && lon >= 60) return 'Asia';
  if (lat >= 15 && lon <= -50) return 'North America';
  if (lat < 15 && lon <= -30 && lon >= -90) return 'South America';
  if (lat < 38 && lon >= -20 && lon < 60) return 'Africa';
  return 'Europe';
}

class _Camera {
  const _Camera(this.scale, this.origin);
  final double scale;
  final Offset origin;

  static _Camera fitWorld(Size viewport) {
    // Fit the inhabited band (84N..60S), not the full 90S..90N projection:
    // the polar ocean rows in the 2000x1000 canvas are empty space that
    // shrank the continents on wide windows. Longitude stays full width.
    final rect = Rect.fromPoints(
      WorldGeometry.project(84, -180),
      WorldGeometry.project(-60, 180),
    );
    final scale =
        math.min(viewport.width / rect.width, viewport.height / rect.height) *
            0.98;
    final origin =
        Offset(viewport.width / 2, viewport.height / 2) - rect.center * scale;
    return _Camera(scale, origin);
  }

  /// Floors the scale at the fit-world scale (the fitted view is the
  /// maximum zoom-out) and keeps the viewport centre on the world, so a
  /// wild drag cannot fling the map into the void with no way back. At
  /// fit scale the pan range collapses to a single point — the camera is
  /// pinned to the fitted framing — and it opens up as you zoom in,
  /// reaching the full centre-in-world range at 1.25x fit.
  ///
  /// The range has to open faster than the zoom anchor moves: zooming at
  /// a focal point right/below the fit origin shifts the origin by up to
  /// |focal - fitOrigin| * (r - 1) per step, so a slack growing slower
  /// than that (the old fitOrigin ± 0.5 * viewport * (r - 1) clamp)
  /// clipped every wheel tick and walked the point under the cursor
  /// sideways — scrolling over the right half of the map slid it instead
  /// of zooming. Interpolating the bounds from fitOrigin to the
  /// centre-in-world range with t = 4 * (r - 1) always leaves room for
  /// the anchor, so wheel/pinch zoom keeps the cursor point put.
  _Camera clamped(Size viewport) {
    final fit = fitWorld(viewport);
    final s = math.max(scale, fit.scale);
    final t = ((s / fit.scale - 1) * 4).clamp(0.0, 1.0).toDouble();
    final w = WorldGeometry.worldW * s;
    final h = WorldGeometry.worldH * s;
    double axis(double v, double disp, double vp, double fitOrigin) {
      final lo = fitOrigin + (vp / 2 - disp - fitOrigin) * t;
      final hi = fitOrigin + (vp / 2 - fitOrigin) * t;
      return v.clamp(math.min(lo, hi), math.max(lo, hi)).toDouble();
    }

    return _Camera(
        s,
        Offset(
          axis(origin.dx, w, viewport.width, fit.origin.dx),
          axis(origin.dy, h, viewport.height, fit.origin.dy),
        ));
  }

  static _Camera fitRect(Size viewport, Rect worldRect, {double padding = 56}) {
    final w = math.max(worldRect.width, 80);
    final h = math.max(worldRect.height, 80);
    final availW = math.max(viewport.width - padding * 2, 1);
    final availH = math.max(viewport.height - padding * 2, 1);
    final scale = math.min(availW / w, availH / h).clamp(0.35, 3.2);
    final origin = Offset(
      viewport.width / 2 - worldRect.center.dx * scale,
      viewport.height / 2 - worldRect.center.dy * scale,
    );
    return _Camera(scale, origin);
  }

  _Camera lerp(_Camera other, double t) => _Camera(
        ui.lerpDouble(scale, other.scale, t)!,
        Offset.lerp(origin, other.origin, t)!,
      );
}

class _MapScreenState extends State<MapScreen>
    with SingleTickerProviderStateMixin {
  WorldGeometry? geo;
  Vps? panelVps;
  String? selectedContinent;
  _Marker? hoveredMarker;
  Offset? hoveredPos;
  Offset? _pointerPos;
  bool _railOpen = true;
  bool _freeCam = false;
  bool _dragging = false;
  bool _panMoved = false;
  _Camera _scaleStartCam = const _Camera(0.5, Offset.zero);
  Offset _scaleStartFocal = Offset.zero;

  late final AnimationController _camCtrl;
  late final CurvedAnimation _camCurve;
  _Camera _camFrom = const _Camera(0.5, Offset.zero);
  _Camera _camTo = const _Camera(0.5, Offset.zero);
  Size _lastSize = Size.zero;

  @override
  void initState() {
    super.initState();
    _camCtrl = AnimationController(
        vsync: this, duration: const Duration(milliseconds: 780));
    _camCurve = CurvedAnimation(parent: _camCtrl, curve: Curves.easeInOutCubic);
    _camCtrl.value = 1;
    WorldGeometry.load().then((g) {
      if (mounted) setState(() => geo = g);
    });
  }

  @override
  void dispose() {
    _camCurve.dispose();
    _camCtrl.dispose();
    super.dispose();
  }

  _Camera get _camera {
    if (!_camCtrl.isAnimating && _camCtrl.value == 1) return _camTo;
    return _camFrom.lerp(_camTo, _camCurve.value);
  }

  void _animateCamera(_Camera target) {
    // Animated flights obey the same floor/pan limits as wheel and pinch
    // gestures — an unclamped continent fit could otherwise settle below
    // the fit-world scale and read as a zoom-out past the whole world.
    if (!_lastSize.isEmpty) target = target.clamped(_lastSize);
    _camFrom = _camera;
    _camTo = target;
    _camCtrl.forward(from: 0);
  }

  void _ensureBaseCamera(Size size) {
    if (size == _lastSize || size.isEmpty) return;
    final prev = _lastSize;
    _lastSize = size;
    // A hand-moved camera survives a resize (rail collapse, window drag):
    // keep the same world point centred instead of snapping back to fit.
    if (_freeCam && prev != Size.zero) {
      final cur = _camera;
      final ratio =
          math.min(size.width / prev.width, size.height / prev.height);
      final ns = cur.scale * ratio;
      final centreWorld =
          (Offset(prev.width / 2, prev.height / 2) - cur.origin) / cur.scale;
      final nc = _Camera(
              ns, Offset(size.width / 2, size.height / 2) - centreWorld * ns)
          .clamped(size);
      _camFrom = nc;
      _camTo = nc;
      _camCtrl.value = 1;
      return;
    }
    final world = _Camera.fitWorld(size);
    if (selectedContinent == null) {
      if (prev == Size.zero) {
        _camFrom = world;
        _camTo = world;
        _camCtrl.value = 1;
      } else {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) _animateCamera(world);
        });
      }
    } else {
      final def = _continents.firstWhere((c) => c.name == selectedContinent);
      final target = _Camera.fitRect(size, def.worldRect);
      if (prev == Size.zero) {
        _camFrom = target;
        _camTo = target;
        _camCtrl.value = 1;
      } else {
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) _animateCamera(target);
        });
      }
    }
  }

  void _selectContinent(String name, Size size) {
    context.read<AppState>().bumpActivity();
    _freeCam = false;
    if (selectedContinent == name) {
      setState(() => selectedContinent = null);
      _animateCamera(_Camera.fitWorld(size));
      return;
    }
    final def = _continents.firstWhere((c) => c.name == name);
    // Selection only flies the camera; markers stay visible worldwide
    // (culled by the viewport), so an open VPS card remains valid.
    setState(() => selectedContinent = name);
    _animateCamera(_Camera.fitRect(size, def.worldRect));
  }

  void _resetToWorld(Size size) {
    // Clicking empty space leaves a continent view; a hand-moved free
    // camera stays put (the fit button is the way back).
    if (selectedContinent == null) return;
    _freeCam = false;
    setState(() => selectedContinent = null);
    _animateCamera(_Camera.fitWorld(size));
  }

  /// The continent a hand-moved camera is framing, or null. A continent
  /// qualifies when the camera is at least as deep as its fit framing and the
  /// viewport centre lies inside its rect shrunk by 10% per side. The raw
  /// rects are generous (Europe reaches down to Tunisia's latitude), so a
  /// view that was already mostly Africa still counted as "inside" Europe and
  /// the stale rail row stayed lit. Of several qualifying continents the one
  /// whose rect centre is nearest wins, so the rail follows the map.
  String? _framingContinent(_Camera cam, Size viewport) {
    if (viewport.isEmpty) return null;
    final centre =
        (Offset(viewport.width / 2, viewport.height / 2) - cam.origin) /
            cam.scale;
    String? best;
    var bestDist = double.infinity;
    for (final def in _continents) {
      final r = def.worldRect;
      if (cam.scale < _Camera.fitRect(viewport, r).scale) continue;
      final insetX = r.width * 0.1;
      final insetY = r.height * 0.1;
      final inner = Rect.fromLTRB(
          r.left + insetX, r.top + insetY, r.right - insetX, r.bottom - insetY);
      if (!inner.contains(centre)) continue;
      final d = (centre - r.center).distance;
      if (d < bestDist) {
        bestDist = d;
        best = def.name;
      }
    }
    return best;
  }

  /// Instant (unanimated) camera set for wheel/pinch/drag. [anchorWorld] is
  /// the world point that must stay under [focal] at the new scale. A
  /// manual move re-selects the rail row for the continent now framed
  /// (the camera itself stays where the user put it).
  void _setCameraInstant(_Camera cam, {Size? viewport}) {
    setState(() {
      _freeCam = true;
      if (viewport != null) {
        // A manual move hands the rail selection to whatever continent the
        // camera now frames (or none), so it never lags behind the map.
        selectedContinent = _framingContinent(cam, viewport);
      }
      _camFrom = cam;
      _camTo = cam;
      _camCtrl.value = 1;
    });
  }

  void _zoomAt(Offset focal, double factor, Size viewport) {
    final cur = _camera;
    _camCtrl.stop();
    final fit = _Camera.fitWorld(viewport).scale;
    final ns = (cur.scale * factor).clamp(fit, fit * 10).toDouble();
    final anchor = (focal - cur.origin) / cur.scale;
    _setCameraInstant(_Camera(ns, focal - anchor * ns).clamped(viewport),
        viewport: viewport);
  }

  void _zoomButtons(double factor) {
    final size = _lastSize;
    if (size.isEmpty) return;
    context.read<AppState>().bumpActivity();
    _zoomAt(Offset(size.width / 2, size.height / 2), factor, size);
  }

  void _fitCamera() {
    final size = _lastSize;
    if (size.isEmpty) return;
    context.read<AppState>().bumpActivity();
    _freeCam = false;
    if (selectedContinent != null) {
      final def = _continents.firstWhere((c) => c.name == selectedContinent);
      _animateCamera(_Camera.fitRect(size, def.worldRect));
    } else {
      _animateCamera(_Camera.fitWorld(size));
    }
  }

  List<_Marker> _allMarkers(List<Vps> vpsList) {
    return vpsList
        .where((v) => v.latitude != 0 || v.longitude != 0)
        .map((v) => _Marker(v, WorldGeometry.project(v.latitude, v.longitude),
            _continentFor(v)))
        .toList();
  }

  @override
  Widget build(BuildContext context) {
    final state = context.watch<AppState>();
    if (geo == null) {
      return const Center(child: CircularProgressIndicator(strokeWidth: 2));
    }

    return LayoutBuilder(builder: (ctx, constraints) {
      final full = Size(constraints.maxWidth, constraints.maxHeight);
      // The rail is a fixed column beside the map, never over it: the map
      // fills only the remaining width, and its fitted view is computed
      // against that area alone.
      final railW = _railOpen ? 176.0 : 54.0;
      final mapSize =
          Size(math.max(full.width - railW, 1), math.max(full.height, 1));
      _ensureBaseCamera(mapSize);

      final all = _allMarkers(state.vpsList);
      // Selecting a continent flies the camera; it never filters markers.
      // Visibility is the viewport's job (the cluster pass below), so a
      // server on another continent stays lit whenever it is on screen.

      final counts = {for (final c in _continents) c.name: 0};
      for (final m in all) {
        if (counts.containsKey(m.continent)) {
          counts[m.continent] = counts[m.continent]! + 1;
        }
      }

      return AnimatedBuilder(
        animation: _camCtrl,
        builder: (context, _) {
          final cam = _camera;
          // Cull clusters outside the viewport (with a small margin for
          // glow/hover at the edges) — the only marker filter there is.
          final viewport =
              Rect.fromLTWH(0, 0, mapSize.width, mapSize.height).inflate(48);
          final clusters = _buildClusters(all, cam)
              .where((c) =>
                  Rect.fromCircle(center: c.center, radius: c.radius + 16)
                      .overlaps(viewport))
              .toList();

          // The World row lights for the fitted-world framing itself
          // (clicked, or reached by zooming all the way out), not while
          // the camera sits in a hand-moved custom framing.
          final fit = _Camera.fitWorld(mapSize);
          final worldFramed =
              (cam.scale - fit.scale).abs() <= fit.scale * 0.001 &&
                  (cam.origin - fit.origin).distance <= 1;
          return Row(
            children: [
              _buildRail(counts, all.length, mapSize,
                  worldFramed: worldFramed),
              Expanded(
                child: ClipRect(
                  child: Stack(
                    children: [
                      MouseRegion(
                        cursor: _dragging
                            ? SystemMouseCursors.grabbing
                            : hoveredMarker != null
                                ? SystemMouseCursors.click
                                : SystemMouseCursors.grab,
                        onHover: (e) {
                          _pointerPos = e.localPosition;
                          final pos = e.localPosition;
                          _Marker? foundMarker;
                          Offset? foundPos;

                          for (final c in clusters.reversed) {
                            for (final item in c.items.reversed) {
                              if ((item.position - pos).distance < 13) {
                                foundMarker = item.marker;
                                foundPos = item.position;
                                break;
                              }
                            }
                            if (foundMarker != null) break;
                          }

                          if (foundMarker?.vps.id != hoveredMarker?.vps.id ||
                              foundPos != hoveredPos) {
                            setState(() {
                              hoveredMarker = foundMarker;
                              hoveredPos = foundPos;
                            });
                          }
                        },
                        onExit: (_) {
                          if (hoveredMarker != null) {
                            setState(() {
                              hoveredMarker = null;
                              hoveredPos = null;
                            });
                          }
                        },
                        child: GestureDetector(
                          behavior: HitTestBehavior.opaque,
                          onTapUp: (d) {
                            // A pan/zoom gesture just ended: the tap that
                            // trails it must not clear the card or reset
                            // the camera the user just moved.
                            if (_panMoved) {
                              _panMoved = false;
                              return;
                            }
                            // 1. Check direct hit on marker dots
                            for (final c in clusters.reversed) {
                              for (final item in c.items.reversed) {
                                if ((item.position - d.localPosition).distance <
                                    13) {
                                  context.read<AppState>().bumpActivity();
                                  setState(() => panelVps = item.marker.vps);
                                  return;
                                }
                              }
                            }
                            // 2. Check hit on cluster ring
                            for (final c in clusters.reversed) {
                              if (c.items.length > 1 &&
                                  (c.center - d.localPosition).distance <=
                                      c.radius + 8) {
                                context.read<AppState>().bumpActivity();
                                setState(
                                    () => panelVps = c.items.first.marker.vps);
                                return;
                              }
                            }
                            // 3. Clicked empty space
                            context.read<AppState>().bumpActivity();
                            setState(() => panelVps = null);
                            _resetToWorld(mapSize);
                          },
                          onScaleStart: (d) {
                            _camCtrl.stop();
                            _scaleStartCam = _camera;
                            _scaleStartFocal = d.localFocalPoint;
                            _panMoved = false;
                            setState(() => _dragging = true);
                          },
                          onScaleUpdate: (d) {
                            _panMoved = _panMoved ||
                                (d.localFocalPoint - _scaleStartFocal)
                                        .distance >
                                    4 ||
                                d.scale != 1.0;
                            final fit = _Camera.fitWorld(mapSize).scale;
                            final ns = (_scaleStartCam.scale * d.scale)
                                .clamp(fit, fit * 10)
                                .toDouble();
                            final anchor =
                                (_scaleStartFocal - _scaleStartCam.origin) /
                                    _scaleStartCam.scale;
                            _setCameraInstant(
                              _Camera(ns, d.localFocalPoint - anchor * ns)
                                  .clamped(mapSize),
                              viewport: mapSize,
                            );
                          },
                          onScaleEnd: (_) {
                            if (_dragging) setState(() => _dragging = false);
                          },
                          child: Listener(
                            onPointerSignal: (e) {
                              if (e is PointerScrollEvent) {
                                // Horizontal-only wheel/touchpad ticks
                                // (dy == 0) carry no zoom intent; without
                                // this guard they read as zoom-in at a
                                // stale focal point.
                                if (e.scrollDelta.dy == 0) return;
                                final focal = _pointerPos ??
                                    Offset(
                                        mapSize.width / 2, mapSize.height / 2);
                                _zoomAt(
                                    focal,
                                    e.scrollDelta.dy > 0 ? 1 / 1.12 : 1.12,
                                    mapSize);
                              }
                            },
                            child: CustomPaint(
                              size: mapSize,
                              painter: _MapPainter(
                                geo: geo!,
                                camera: cam,
                                clusters: clusters,
                                selectedId: panelVps?.id,
                                hoveredId: hoveredMarker?.vps.id,
                                hoveredMarker: hoveredMarker,
                                hoveredPos: hoveredPos,
                              ),
                            ),
                          ),
                        ),
                      ),
                      if (panelVps != null)
                        Positioned(
                          right: 16,
                          top: 14,
                          child: _VpsMapCard(
                            vps: state.vpsList.firstWhere(
                                (v) => v.id == panelVps!.id,
                                orElse: () => panelVps!),
                            snap: state.snapshots[panelVps!.id],
                            onClose: () => setState(() => panelVps = null),
                            onStats: () =>
                                AppShell.of(context).goToServer(panelVps!.id),
                          ),
                        ),
                    ],
                  ),
                ),
              ),
            ],
          );
        },
      );
    });
  }

  /// Fixed left column beside the map: continent fly-tos on top, zoom
  /// controls pinned to the bottom. Collapsed it narrows to a strip with
  /// just the expand chevron and vertical zoom buttons. No floating card
  /// and no decorative header — the rows are the content.
  Widget _buildRail(Map<String, int> counts, int total, Size mapSize,
      {bool worldFramed = false}) {
    final decoration = BoxDecoration(
      color: BeacleColors.surface,
      border: Border(right: BorderSide(color: BeacleColors.border)),
    );
    void zoomIn() => _zoomButtons(1.35);
    void zoomOut() => _zoomButtons(1 / 1.35);
    if (!_railOpen) {
      return Container(
        width: 54,
        decoration: decoration,
        child: Column(
          children: [
            const SizedBox(height: 10),
            IconButton(
              icon:
                  Icon(Icons.chevron_right, size: 16, color: BeacleColors.text),
              visualDensity: VisualDensity.compact,
              constraints: const BoxConstraints.tightFor(width: 28, height: 28),
              padding: EdgeInsets.zero,
              onPressed: () => setState(() => _railOpen = true),
            ),
            const SizedBox(height: 8),
            _CamControls(
                vertical: true,
                onZoomIn: zoomIn,
                onZoomOut: zoomOut,
                onFit: _fitCamera),
          ],
        ),
      );
    }
    return Container(
      width: 176,
      decoration: decoration,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Align(
            alignment: Alignment.centerRight,
            child: IconButton(
              icon: Icon(Icons.chevron_left,
                  size: 16, color: BeacleColors.textDim),
              visualDensity: VisualDensity.compact,
              constraints: const BoxConstraints.tightFor(width: 28, height: 28),
              padding: EdgeInsets.zero,
              onPressed: () => setState(() => _railOpen = false),
            ),
          ),
          for (final c in _continents)
            _ContinentRow(
              name: c.name,
              count: counts[c.name] ?? 0,
              selected: selectedContinent == c.name,
              onTap: () => _selectContinent(c.name, mapSize),
            ),
          Padding(
            padding: EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            child: Divider(height: 1, color: BeacleColors.border),
          ),
          _ContinentRow(
            name: 'World',
            count: total,
            selected:
                selectedContinent == null && (!_freeCam || worldFramed),
            dim: selectedContinent != null,
            onTap: () {
              context.read<AppState>().bumpActivity();
              _freeCam = false;
              setState(() => selectedContinent = null);
              _animateCamera(_Camera.fitWorld(mapSize));
            },
          ),
          const Spacer(),
          Padding(
            padding: EdgeInsets.symmetric(horizontal: 12, vertical: 6),
            child: Divider(height: 1, color: BeacleColors.border),
          ),
          _CamControls(onZoomIn: zoomIn, onZoomOut: zoomOut, onFit: _fitCamera),
          const SizedBox(height: 10),
        ],
      ),
    );
  }
}

/// Zoom/fit buttons for the free camera. Horizontal row inside the
/// expanded left bar; vertical stack in the collapsed pill.
class _CamControls extends StatelessWidget {
  final VoidCallback onZoomIn;
  final VoidCallback onZoomOut;
  final VoidCallback onFit;
  final bool vertical;
  const _CamControls(
      {required this.onZoomIn,
      required this.onZoomOut,
      required this.onFit,
      this.vertical = false});

  Widget _btn(BuildContext context, IconData icon, VoidCallback onPressed) =>
      IconButton(
        icon: Icon(icon, size: 15, color: BeacleColors.text),
        visualDensity: VisualDensity.compact,
        constraints: const BoxConstraints.tightFor(width: 28, height: 28),
        padding: EdgeInsets.zero,
        onPressed: onPressed,
      );

  @override
  Widget build(BuildContext context) {
    final buttons = [
      _btn(context, Icons.add, onZoomIn),
      _btn(context, Icons.remove, onZoomOut),
      _btn(context, Icons.fit_screen, onFit),
    ];
    return vertical
        ? Column(mainAxisSize: MainAxisSize.min, children: buttons)
        : Row(
            mainAxisAlignment: MainAxisAlignment.spaceEvenly,
            children: buttons);
  }
}

class _ContinentRow extends StatefulWidget {
  final String name;
  final int count;
  final bool selected;
  final bool dim;
  final VoidCallback onTap;
  const _ContinentRow({
    required this.name,
    required this.count,
    required this.selected,
    required this.onTap,
    this.dim = false,
  });

  @override
  State<_ContinentRow> createState() => _ContinentRowState();
}

class _ContinentRowState extends State<_ContinentRow> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final active = widget.selected || _hover;
    return MouseRegion(
      onEnter: (_) => setState(() => _hover = true),
      onExit: (_) => setState(() => _hover = false),
      cursor: SystemMouseCursors.click,
      child: GestureDetector(
        onTap: widget.onTap,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 140),
          margin: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
          decoration: BoxDecoration(
            color: widget.selected
                ? BeacleColors.glassHi
                : active
                    ? BeacleColors.hover
                    : Colors.transparent,
            borderRadius: BorderRadius.circular(12),
            border: widget.selected
                ? Border.all(color: BeacleColors.borderGlow)
                : null,
          ),
          child: Row(
            children: [
              Expanded(
                child: Text(
                  context.l.t('mapC_${widget.name}'),
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight:
                        widget.selected ? FontWeight.w600 : FontWeight.w400,
                    color:
                        widget.dim ? BeacleColors.textDim : BeacleColors.text,
                  ),
                ),
              ),
              Text(
                '${widget.count}',
                style: TextStyle(
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                  color: widget.count > 0
                      ? BeacleColors.text
                      : BeacleColors.textDim,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _VpsMapCard extends StatelessWidget {
  final Vps vps;
  final VpsSnapshot? snap;
  final VoidCallback onClose;
  final VoidCallback onStats;
  const _VpsMapCard({
    required this.vps,
    required this.snap,
    required this.onClose,
    required this.onStats,
  });

  @override
  Widget build(BuildContext context) {
    final m = snap?.metrics;
    return Material(
      color: Colors.transparent,
      child: GlassCard(
        width: 280,
        padding: EdgeInsets.zero,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 14, 6, 10),
              child: Row(
                children: [
                  StatusDot(vps.status, size: 9),
                  const SizedBox(width: 8),
                  Expanded(
                    child: Text(vps.name,
                        style: const TextStyle(
                            fontSize: 14, fontWeight: FontWeight.w600)),
                  ),
                  IconButton(
                    icon: Icon(Icons.close,
                        size: 16, color: BeacleColors.textDim),
                    visualDensity: VisualDensity.compact,
                    onPressed: onClose,
                  ),
                ],
              ),
            ),
            Divider(height: 1, color: BeacleColors.border),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 14, 16, 8),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(vps.host,
                      style: TextStyle(
                          fontSize: 11,
                          color: BeacleColors.textDim,
                          fontFamily: 'Consolas')),
                  if (vps.publicIp.isNotEmpty) ...[
                    const SizedBox(height: 4),
                    Text(context.l.f('mapPublic', {'ip': vps.publicIp}),
                        style: TextStyle(
                            fontSize: 11,
                            color: BeacleColors.textDim,
                            fontFamily: 'Consolas')),
                  ],
                  if (vps.location.isNotEmpty) ...[
                    const SizedBox(height: 4),
                    Text(vps.location,
                        style: TextStyle(
                            fontSize: 11, color: BeacleColors.textDim)),
                  ],
                  const SizedBox(height: 14),
                  if (m != null) ...[
                    MetricBar(label: 'CPU', percent: m.cpuPercent),
                    const SizedBox(height: 10),
                    MetricBar(
                        label: 'RAM',
                        percent: m.memPercent,
                        detail:
                            '${fmtBytes(m.memUsedBytes)} / ${fmtBytes(m.memTotalBytes)}'),
                    if (m.disks.isNotEmpty) ...[
                      const SizedBox(height: 10),
                      MetricBar(
                          label: context.l.t('mapDisk'),
                          percent: m.disks.first.usedPercent),
                    ],
                    const SizedBox(height: 12),
                    Text(
                      '${context.l.f('srvCoresLoad', {
                            'n': m.cpuCores,
                            'load': m.load1.toStringAsFixed(2)
                          })} · ${context.l.f('mapUp', {
                            't': context.l.uptime(m.uptimeSeconds)
                          })}',
                      style:
                          TextStyle(fontSize: 11, color: BeacleColors.textDim),
                    ),
                  ] else
                    Text(context.l.t('svcWaiting'),
                        style: TextStyle(
                            fontSize: 12, color: BeacleColors.textDim)),
                ],
              ),
            ),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 8, 16, 16),
              child: SizedBox(
                width: double.infinity,
                child: SmallButton(context.l.t('actStats'),
                    icon: Icons.dns_outlined, onPressed: onStats),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _MapPainter extends CustomPainter {
  final WorldGeometry geo;
  final _Camera camera;
  final List<_Cluster> clusters;
  final String? selectedId;
  final String? hoveredId;
  final _Marker? hoveredMarker;
  final Offset? hoveredPos;

  _MapPainter({
    required this.geo,
    required this.camera,
    required this.clusters,
    required this.selectedId,
    required this.hoveredId,
    required this.hoveredMarker,
    required this.hoveredPos,
  });

  @override
  void paint(Canvas canvas, Size canvasSize) {
    // Hard clip — zoomed geometry must not spill into the continent sidebar.
    canvas.save();
    canvas.clipRect(Offset.zero & canvasSize);

    canvas.drawRect(Offset.zero & canvasSize, Paint()..color = BeacleColors.bg);

    canvas.save();
    canvas.translate(camera.origin.dx, camera.origin.dy);
    canvas.scale(camera.scale);

    // Land fill
    canvas.drawPath(
        geo.landPath, Paint()..color = BeacleColors.palette.mapLand);
    // Coastline / land outline sketches
    canvas.drawPath(
      geo.landPath,
      Paint()
        ..color = BeacleColors.palette.mapCoast
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.15 / camera.scale
        ..isAntiAlias = true,
    );
    canvas.drawPath(
      geo.landPath,
      Paint()
        ..color = BeacleColors.palette.mapCoastInner
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.55 / camera.scale
        ..isAntiAlias = true,
    );
    // Country borders: half the coastline's weight and a dimmer grey, so they
    // read as detail inside a landmass instead of competing with its outline.
    canvas.drawPath(
      geo.borderPath,
      Paint()
        ..color = BeacleColors.palette.mapBorder
        ..style = PaintingStyle.stroke
        ..strokeWidth = 0.55 / camera.scale
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round
        ..isAntiAlias = true,
    );
    canvas.restore();

    // Draw clusters
    for (final cluster in clusters) {
      if (cluster.items.length > 1) {
        // Enclosing circular backdrop
        canvas.drawCircle(
          cluster.center,
          cluster.radius + 5,
          Paint()..color = BeacleColors.palette.mapClusterBg,
        );

        // Orbit ring
        canvas.drawCircle(
          cluster.center,
          cluster.radius,
          Paint()
            ..color = BeacleColors.palette.mapRing
            ..style = PaintingStyle.stroke
            ..strokeWidth = 1.0,
        );

        // Connecting spoke lines
        final spokePaint = Paint()
          ..color = BeacleColors.palette.mapSpoke
          ..strokeWidth = 0.8;
        for (final item in cluster.items) {
          canvas.drawLine(cluster.center, item.position, spokePaint);
        }

        // Center hub dot
        canvas.drawCircle(
          cluster.center,
          2.5,
          Paint()..color = BeacleColors.textDim.withValues(alpha: 0.6),
        );
      }

      // Draw VPS dots
      for (final item in cluster.items) {
        final pos = item.position;
        final color = BeacleColors.statusColor(item.marker.vps.status);
        final hot = item.marker.vps.id == selectedId;
        final hovered = item.marker.vps.id == hoveredId;

        // Outer glow
        canvas.drawCircle(
          pos,
          hot ? 11 : (hovered ? 9 : 8),
          Paint()
            ..color =
                color.withValues(alpha: hot ? 0.35 : (hovered ? 0.28 : 0.18)),
        );

        // Dot body
        canvas.drawCircle(
          pos,
          hot ? 7 : (hovered ? 6 : 5),
          Paint()..color = color,
        );

        // Selection / hover stroke
        if (hot) {
          canvas.drawCircle(
            pos,
            7,
            Paint()
              ..color = BeacleColors.text
              ..style = PaintingStyle.stroke
              ..strokeWidth = 1.2,
          );
        } else if (hovered) {
          canvas.drawCircle(
            pos,
            6,
            Paint()
              ..color = BeacleColors.text.withValues(alpha: 0.75)
              ..style = PaintingStyle.stroke
              ..strokeWidth = 1.0,
          );
        }
      }
    }

    // Hover tooltip
    if (hoveredMarker != null &&
        hoveredPos != null &&
        selectedId != hoveredMarker!.vps.id) {
      final name = hoveredMarker!.vps.name;
      final loc = hoveredMarker!.vps.location.isNotEmpty
          ? ' · ${hoveredMarker!.vps.location}'
          : '';
      final text = '$name$loc';

      final textPainter = TextPainter(
        text: TextSpan(
          text: text,
          style: TextStyle(
            color: BeacleColors.text,
            fontSize: 11,
            fontWeight: FontWeight.w500,
          ),
        ),
        textDirection: TextDirection.ltr,
      )..layout();

      const padX = 8.0;
      const padY = 4.0;
      final boxW = textPainter.width + padX * 2;
      final boxH = textPainter.height + padY * 2;

      var tipX = hoveredPos!.dx - boxW / 2;
      var tipY = hoveredPos!.dy - boxH - 12;
      if (tipX < 8) tipX = 8;
      if (tipX + boxW > canvasSize.width - 8) {
        tipX = canvasSize.width - 8 - boxW;
      }
      if (tipY < 8) tipY = hoveredPos!.dy + 14;

      final tipRect = Rect.fromLTWH(tipX, tipY, boxW, boxH);
      final tipRRect =
          RRect.fromRectAndRadius(tipRect, const Radius.circular(6));

      canvas.drawRRect(
        tipRRect,
        Paint()..color = BeacleColors.palette.mapTip,
      );
      canvas.drawRRect(
        tipRRect,
        Paint()
          ..color = BeacleColors.border
          ..style = PaintingStyle.stroke
          ..strokeWidth = 1.0,
      );

      textPainter.paint(canvas, Offset(tipX + padX, tipY + padY));
    }

    canvas.restore();
  }

  @override
  bool shouldRepaint(_MapPainter old) =>
      old.camera.scale != camera.scale ||
      old.camera.origin != camera.origin ||
      old.clusters.length != clusters.length ||
      old.selectedId != selectedId ||
      old.hoveredId != hoveredId ||
      old.hoveredPos != hoveredPos;
}
