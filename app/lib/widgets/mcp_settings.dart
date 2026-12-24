import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../config.dart';
import '../l10n/strings.dart';
import '../state/app_state.dart';
import '../theme.dart';
import 'common.dart';

/// Settings → MCP: which AI agents may connect, and what they may do on each
/// server: nothing, read, everything, or exactly the tools ticked.
class McpSettings extends StatefulWidget {
  const McpSettings({super.key});

  @override
  State<McpSettings> createState() => _McpSettingsState();
}

class _McpSettingsState extends State<McpSettings> {
  List<Map<String, dynamic>> _clients = [], _servers = [], _tools = [];
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    List<Map<String, dynamic>> rows(Object? l) => ((l as List?) ?? const []).cast<Map<String, dynamic>>();
    try {
      final r = await context.read<AppState>().api.get('/api/mcp') as Map<String, dynamic>;
      if (!mounted) return;
      setState(() {
        _clients = rows(r['clients']);
        _servers = rows(r['servers']);
        _tools = rows(r['tools']);
        _error = null;
        _loading = false;
      });
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = '$e';
          _loading = false;
        });
      }
    }
  }

  Future<void> _do(Future<void> Function(AppState state) f) async {
    final state = context.read<AppState>();
    state.onUserAction();
    try {
      await f(state);
    } catch (e) {
      if (mounted) showToast(context, '$e', error: true);
    }
    if (mounted) await _load();
  }

  Future<void> _add() async {
    final c = TextEditingController();
    final name = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ctx.l.t('mcpAdd')),
        content: SizedBox(
          width: 420,
          child: TextField(
            controller: c,
            autofocus: true,
            maxLength: 40,
            decoration: InputDecoration(hintText: ctx.l.t('mcpNameHint'), isDense: true),
            onSubmitted: (v) => Navigator.pop(ctx, v.trim()),
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: Text(ctx.l.t('cancel'))),
          TextButton(onPressed: () => Navigator.pop(ctx, c.text.trim()), child: Text(ctx.l.t('mcpAdd'))),
        ],
      ),
    );
    c.dispose();
    if (name == null || name.isEmpty || !mounted) return;
    await _do((state) async {
      final r = await state.api.post('/api/mcp/clients', body: {'name': name}) as Map;
      if (mounted) await _showToken('${r['name']}', '${r['token']}');
    });
  }

  Future<void> _showToken(String name, String token) => showDialog<void>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) {
          Widget block(String label, String value) => Padding(
                padding: const EdgeInsets.only(top: 14),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(label, style: TextStyle(fontSize: 12, color: BeacleColors.textDim)),
                  const SizedBox(height: 6),
                  CopyField(value),
                ]),
              );
          const url = '$localBackendUrl/mcp';
          return AlertDialog(
            title: Text(ctx.l.f('mcpConnectTitle', {'name': name})),
            content: SizedBox(
              width: 560,
              child: SingleChildScrollView(
                child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(ctx.l.t('mcpTokenOnce'), style: TextStyle(fontSize: 12, color: BeacleColors.warn)),
                  block('Claude Code',
                      'claude mcp add --scope user --transport http beacle $url --header "Authorization: Bearer $token"'),
                  block(
                      ctx.l.t('mcpOther'),
                      '{\n  "mcpServers": {\n    "beacle": {\n      "type": "http",\n      "url": "$url",\n'
                      '      "headers": { "Authorization": "Bearer $token" }\n    }\n  }\n}'),
                ]),
              ),
            ),
            actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: Text(ctx.l.t('close')))],
          );
        },
      );

  Future<void> _remove(Map<String, dynamic> client) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(ctx.l.f('mcpRemoveTitle', {'name': client['name']})),
        content: Text(ctx.l.t('mcpRemoveBody'), style: const TextStyle(fontSize: 13)),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(ctx.l.t('cancel'))),
          TextButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(ctx.l.t('remove'), style: TextStyle(color: BeacleColors.err)),
          ),
        ],
      ),
    );
    if (ok == true && mounted) await _do((s) => s.api.delete('/api/mcp/clients/${client['id']}'));
  }

  Future<void> _setMode(Map<String, dynamic> server, String mode) async {
    var tools = const <String>[];
    if (mode == 'custom') {
      final picked = await _pickTools(server);
      if (picked == null || !mounted) return;
      tools = picked;
    } else if (mode == server['mode']) {
      return;
    }
    await _do((s) => s.api.put('/api/mcp/access/${server['id']}', body: {'mode': mode, 'tools': tools}));
  }

  /// Starts from what the server allows now, so "read plus one more" is one tick.
  Future<List<String>?> _pickTools(Map<String, dynamic> server) {
    final offered = [
      for (final t in _tools)
        if (server['ssh'] != true || t['ssh'] == true) t
    ];
    final picked = <String>{
      for (final t in offered)
        if (switch (server['mode']) {
          'full' => true,
          'read' => t['write'] != true,
          'custom' => (server['tools'] as List).contains(t['name']),
          _ => false,
        })
          '${t['name']}'
    };
    final groups = <String>{for (final t in offered) '${t['group']}'};
    return showDialog<List<String>>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, set) => AlertDialog(
          title: Text(ctx.l.f('mcpPickTitle', {'name': server['name']})),
          content: SizedBox(
            width: 620,
            height: 460,
            child: SingleChildScrollView(
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                for (final g in groups) ...[
                  Padding(
                    padding: const EdgeInsets.only(top: 10, bottom: 4),
                    child: Text(g.toUpperCase(),
                        style: TextStyle(fontSize: 11, letterSpacing: 0.9, color: BeacleColors.textDim)),
                  ),
                  Wrap(children: [
                    for (final t in offered.where((t) => t['group'] == g))
                      SizedBox(
                        width: 300,
                        child: CheckboxListTile(
                          dense: true,
                          contentPadding: EdgeInsets.zero,
                          visualDensity: VisualDensity.compact,
                          controlAffinity: ListTileControlAffinity.leading,
                          value: picked.contains(t['name']),
                          title: Text('${t['name']}', style: const TextStyle(fontSize: 12.5)),
                          secondary: t['write'] == true
                              ? Tooltip(
                                  message: ctx.l.t('mcpWrites'),
                                  child: Icon(Icons.edit_outlined, size: 14, color: BeacleColors.warn))
                              : null,
                          onChanged: (v) =>
                              set(() => v == true ? picked.add('${t['name']}') : picked.remove(t['name'])),
                        ),
                      ),
                  ]),
                ],
              ]),
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx), child: Text(ctx.l.t('cancel'))),
            TextButton(onPressed: () => Navigator.pop(ctx, picked.toList()), child: Text(ctx.l.t('save'))),
          ],
        ),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    final dim = TextStyle(fontSize: 12, color: BeacleColors.textDim, height: 1.5);
    if (_loading) return const Center(child: CircularProgressIndicator(strokeWidth: 2));
    if (_error != null) {
      return Padding(padding: const EdgeInsets.all(20), child: Text(_error!, style: TextStyle(color: BeacleColors.err)));
    }
    return SmoothListView(padding: const EdgeInsets.all(20), children: [
      Text(l.t('mcpIntro'), style: dim),
      const SizedBox(height: 16),
      PanelCard(
        title: l.t('mcpAgents'),
        trailing: SmallButton(l.t('mcpAdd'), icon: Icons.add, onPressed: _add),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          if (_clients.isEmpty) Text(l.t('mcpNone'), style: dim),
          for (final c in _clients)
            Row(children: [
              Expanded(child: Text('${c['name']}', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w500))),
              Text(
                  c['last_used'] == null
                      ? l.t('mcpNeverUsed')
                      : l.f('mcpLastUsed', {'when': l.ago(DateTime.parse('${c['last_used']}'))}),
                  style: dim),
              const SizedBox(width: 8),
              IconButton(
                icon: Icon(Icons.delete_outline, size: 16, color: BeacleColors.err),
                tooltip: l.t('remove'),
                visualDensity: VisualDensity.compact,
                onPressed: () => _remove(c),
              ),
            ]),
        ]),
      ),
      const SizedBox(height: 16),
      PanelCard(
        title: l.t('mcpServers'),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(l.t('mcpServersHint'), style: dim),
          const SizedBox(height: 10),
          for (final s in _servers) ...[
            Divider(height: 1, color: BeacleColors.cardBorder),
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Row(children: [
                Expanded(
                  child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                    Text('${s['name']}', style: const TextStyle(fontSize: 13, fontWeight: FontWeight.w500)),
                    if (s['ssh'] == true) Text(l.t('mcpSshHost'), style: TextStyle(fontSize: 11, color: BeacleColors.textDim)),
                  ]),
                ),
                for (final (mode, label) in [
                  ('off', l.t('mcpOff')),
                  if (s['ssh'] != true) ('read', l.t('mcpRead')),
                  ('full', l.t('mcpFull')),
                  if (s['ssh'] != true) ('custom', l.t('mcpCustom')),
                ])
                  Padding(
                    padding: const EdgeInsets.only(left: 6),
                    child: TabChip(
                      label: label,
                      count: mode == 'custom' && s['mode'] == 'custom' ? (s['tools'] as List).length : null,
                      selected: s['mode'] == mode,
                      onTap: () => _setMode(s, mode),
                    ),
                  ),
              ]),
            ),
          ],
        ]),
      ),
    ]);
  }
}
