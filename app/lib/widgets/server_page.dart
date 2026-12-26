import 'dart:async';

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../api/api_client.dart';
import '../l10n/strings.dart';
import '../models/models.dart';
import '../state/app_state.dart';
import '../theme.dart';
import 'common.dart';

typedef Json = Map<String, dynamic>;

List<Json> rowsOf(Object? l) => ((l as List?) ?? const []).cast<Json>();
String strOf(Json j, String k) => '${j[k] ?? ''}';
int intOf(Json j, String k) => (j[k] as num?)?.toInt() ?? 0;

/// What a tab of [ServerPage] draws from.
class ServerView<T> {
  final Vps vps;
  final T data;

  /// What is typed in the filter, in small letters.
  final String filter;
  final Future<void> Function() reload;
  const ServerView(this.vps, this.data, this.filter, this.reload);

  bool matches(Iterable<Object?> words) => filter.isEmpty || words.join(' ').toLowerCase().contains(filter);

  /// Runs a change, says when it failed, and reads everything again.
  Future<void> change(BuildContext context, Future<void> Function() f) async {
    context.read<AppState>().onUserAction();
    try {
      await f();
    } catch (e) {
      if (context.mounted) showToast(context, '$e', error: true);
    }
    await reload();
  }
}

class ServerTab<T> {
  final String label;
  final int? Function(T data)? count;
  final List<Widget> Function(BuildContext context, ServerView<T> view) build;
  const ServerTab(this.label, this.build, {this.count});
}

/// A screen about one server at a time: server picker, filter, tabs. Asks the
/// server when opened and every 30 seconds while it stays open.
class ServerPage<T> extends StatefulWidget {
  final String hint;
  final List<ServerTab<T>> tabs;
  final Future<T> Function(ApiClient api, Vps vps) load;
  const ServerPage({super.key, required this.hint, required this.tabs, required this.load});

  @override
  State<ServerPage<T>> createState() => _ServerPageState<T>();
}

class _ServerPageState<T> extends State<ServerPage<T>> {
  // Network and Security share the server, and each remembers its tab.
  static String? _server;
  static final Map<Type, int> _tabs = {};

  T? _data;
  String? _of; // the server _data is about
  String? _error;
  bool _loading = false;
  String _filter = '';
  Timer? _timer;

  int get _tab => _tabs[T] ?? 0;

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(seconds: 30), (_) => _load());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Vps? _pick(AppState state) {
    final list = state.vpsList;
    return list.where((v) => v.id == _server).firstOrNull ??
        list.where((v) => v.online).firstOrNull ??
        list.firstOrNull;
  }

  Future<void> _load() async {
    final state = context.read<AppState>();
    final vps = _pick(state);
    if (vps == null || !vps.online) return;
    setState(() => _loading = true);
    try {
      final d = await widget.load(state.api, vps);
      if (!mounted || _pick(state)?.id != vps.id) return;
      setState(() {
        _data = d;
        _of = vps.id;
        _error = null;
      });
    } catch (e) {
      if (!mounted || _pick(state)?.id != vps.id) return;
      // An agent from before this screen does not know the route.
      final old = e is ApiException && e.status == 404;
      setState(() => _error = old ? L.read(context).t('spOldAgent') : '$e');
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final state = context.watch<AppState>();
    final l = context.l;
    final vps = _pick(state);
    if (vps == null) return Center(child: Text(l.t('dockerNoVps'), style: TextStyle(color: BeacleColors.textDim)));
    final data = _of == vps.id ? _data : null;
    return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
        child: Row(children: [
          SizedBox(
            width: 220,
            child: DropdownButtonHideUnderline(
              child: DropdownButton<String>(
                isExpanded: true,
                value: vps.id,
                dropdownColor: BeacleColors.surfaceHi,
                style: TextStyle(fontSize: 13, color: BeacleColors.text),
                items: [
                  for (final v in state.vpsList)
                    DropdownMenuItem(
                        value: v.id,
                        child: Row(children: [
                          StatusDot(v.status, size: 7),
                          const SizedBox(width: 8),
                          Flexible(child: Text(v.name, overflow: TextOverflow.ellipsis)),
                        ]))
                ],
                onChanged: (v) {
                  setState(() {
                    _server = v;
                    _error = null;
                  });
                  _load();
                },
              ),
            ),
          ),
          const SizedBox(width: 16),
          SizedBox(
            width: 240,
            child: TextField(
              decoration: InputDecoration(hintText: widget.hint, prefixIcon: const Icon(Icons.search, size: 16)),
              onChanged: (v) => setState(() => _filter = v.trim().toLowerCase()),
            ),
          ),
          const SizedBox(width: 12),
          SmallButton(l.t('refresh'), icon: Icons.refresh, onPressed: _loading ? null : _load),
        ]),
      ),
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 0, 16, 10),
        child: Wrap(spacing: 6, runSpacing: 6, children: [
          for (final (i, t) in widget.tabs.indexed)
            TabChip(
                label: t.label,
                count: data == null || t.count == null ? null : t.count!(data),
                selected: i == _tab,
                onTap: () => setState(() => _tabs[T] = i)),
        ]),
      ),
      const Divider(height: 1),
      Expanded(
        child: !vps.online
            ? Center(child: Text(l.t('svcStale'), style: TextStyle(color: BeacleColors.textDim)))
            : data == null
                ? Center(
                    child: _error == null
                        ? const CircularProgressIndicator(strokeWidth: 2)
                        : Padding(
                            padding: const EdgeInsets.all(24),
                            child: Text(_error!, textAlign: TextAlign.center, style: TextStyle(color: BeacleColors.textDim))))
                : SmoothListView(padding: const EdgeInsets.all(16), children: [
                    if (_error != null)
                      Padding(
                          padding: const EdgeInsets.only(bottom: 10),
                          child: Text(_error!, style: TextStyle(fontSize: 12, color: BeacleColors.err))),
                    ...widget.tabs[_tab].build(context, ServerView(vps, data as T, _filter, _load)),
                  ]),
      ),
    ]);
  }
}

/// Whose address this is, as far as Beacle knows: one of your servers, a
/// private network, or somebody on the internet.
(String, bool mine) whoIs(BuildContext context, String address) {
  if (address.isEmpty) return ('?', false); // many servers have an empty field too
  final v = context
      .read<AppState>()
      .vpsList
      .where((v) => [v.host, v.publicIp, v.lanIp, v.wgTunnelIp].contains(address))
      .firstOrNull;
  if (v != null) return (v.name, true);
  final l = L.read(context);
  final p = address.split('.').map(int.tryParse).toList();
  if (p.length == 4 && !p.contains(null)) {
    final (a, b) = (p[0]!, p[1]!);
    if (a == 100 && b >= 64 && b < 128) return ('Tailscale', false);
    if (a == 10 || a == 127 || (a == 172 && b >= 16 && b < 32) || (a == 192 && b == 168)) {
      return (l.t('spPrivate'), false);
    }
  } else if (RegExp(r'^(f[cd]|fe80|::1$)', caseSensitive: false).hasMatch(address)) {
    return (l.t('spPrivate'), false);
  }
  return (l.t('spInternet'), false);
}
