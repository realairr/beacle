import 'dart:async';

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../api/api_client.dart';
import '../config.dart';
import '../l10n/strings.dart';
import '../models/models.dart';
import '../state/app_state.dart';
import '../theme.dart';
import 'common.dart';
import 'wg_port_field.dart';

Widget tailscaleRequirementBanner() => Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: BeacleColors.surfaceHi,
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: BeacleColors.border),
      ),
      child: Text(
        tailscaleRequirement,
        style: TextStyle(fontSize: 11, color: BeacleColors.textDim, height: 1.45),
      ),
    );

Future<void> showAddVpsDialog(BuildContext context) async {
  await showDialog(
    context: context,
    barrierDismissible: false,
    builder: (_) => const _AddServerDialog(),
  );
}

class _AddServerDialog extends StatefulWidget {
  const _AddServerDialog();

  @override
  State<_AddServerDialog> createState() => _AddServerDialogState();
}

class _AddServerDialogState extends State<_AddServerDialog> {
  final _name = TextEditingController();
  final _host = TextEditingController();
  String _port = '';

  // WireGuard is the default. Tailscale shows the same one command plus the
  // tailnet devices that are not added as a server yet.
  bool _useTailscale = false;
  bool _busy = false;
  String? _error;

  // WireGuard flow: create entry first, then show its one-time command.
  Vps? _created;
  String? _installCmd;
  bool _waiting = false;
  bool _timedOut = false;
  bool _online = false;

  // Tailscale flow: one generic command on top, devices below.
  bool _tsLoading = false;
  List<TailscaleDevice>? _tsDevices;
  String? _tsError;
  String? _tsAdding;

  @override
  void dispose() {
    _name.dispose();
    _host.dispose();
    super.dispose();
  }

  Future<void> _createWireGuard() async {
    final port = parseWgPort(_port);
    if (_busy || port == null) return;
    final host = _host.text.trim();
    if (host.isEmpty) {
      setState(() => _error = context.l.t('addServerHostHint'));
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });
    final state = context.read<AppState>();
    try {
      state.onUserAction();
      final name = _name.text.trim().isEmpty ? host : _name.text.trim();
      final vps = await state.api.createVps(
        name: name,
        transport: 'wireguard',
        publicIp: host,
        wgPort: port,
      );
      final cmd = await state.api.wireGuardInstallCommand(vps.id);
      if (!mounted) return;
      setState(() {
        _created = vps;
        _installCmd = cmd;
        _busy = false;
        _waiting = true;
      });
      _waitOnline(vps.id);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _busy = false;
        _error = '$e';
      });
    }
  }

  Future<void> _waitOnline(String id) async {
    final state = context.read<AppState>();
    final end = DateTime.now().add(const Duration(seconds: 90));
    while (mounted && DateTime.now().isBefore(end)) {
      await state.refreshAll();
      final v = state.vpsList.where((x) => x.id == id).firstOrNull;
      if (v != null && v.online) {
        if (mounted) setState(() { _waiting = false; _online = true; });
        return;
      }
      await Future.delayed(const Duration(seconds: 2));
    }
    if (mounted) setState(() { _waiting = false; _timedOut = true; });
  }

  Future<void> _loadTailscaleDevices() async {
    setState(() {
      _tsLoading = true;
      _tsError = null;
    });
    try {
      final devices = await context.read<AppState>().api.tailscaleDevices();
      if (!mounted) return;
      setState(() {
        _tsDevices = devices;
        _tsLoading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _tsLoading = false;
        _tsError = e is ApiException && e.status == 503 ? tailscaleNotOnPc : '$e';
      });
    }
  }

  List<TailscaleDevice> _newDevices(List<TailscaleDevice> all) {
    final vpsList = context.read<AppState>().vpsList;
    final knownNames = <String>{};
    final knownIps = <String>{};
    for (final v in vpsList) {
      if (v.tailscaleName.isNotEmpty) knownNames.add(v.tailscaleName.toLowerCase());
      if (v.name.isNotEmpty) knownNames.add(v.name.toLowerCase());
      if (v.host.isNotEmpty) knownIps.add(v.host);
      if (v.publicIp.isNotEmpty) knownIps.add(v.publicIp);
    }
    return all.where((d) {
      if (d.self) return false;
      if (knownNames.contains(d.name.toLowerCase())) return false;
      for (final ip in d.ips) {
        if (knownIps.contains(ip)) return false;
      }
      return true;
    }).toList();
  }

  Future<void> _addTailscaleDevice(TailscaleDevice d) async {
    setState(() {
      _tsAdding = d.name;
      _error = null;
    });
    final state = context.read<AppState>();
    try {
      state.onUserAction();
      final ip = d.ips.isNotEmpty ? d.ips.first : '';
      await state.api.createVps(name: d.name, tailscaleName: d.name, tailscaleIp: ip);
      await state.refreshAll();
      if (!mounted) return;
      setState(() {
        _tsAdding = null;
        _tsDevices = _tsDevices?.where((x) => x.name != d.name).toList();
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _tsAdding = null;
        _error = '$e';
      });
    }
  }

  Widget _modeSwitch(BuildContext context) {
    final l = context.l;
    return Row(
      children: [
        ChoiceChip(
          label: const Text('WireGuard'),
          selected: !_useTailscale,
          onSelected: (_) => setState(() {
            _useTailscale = false;
            _error = null;
          }),
        ),
        const SizedBox(width: 8),
        ChoiceChip(
          label: Text(l.t('methodTs')),
          selected: _useTailscale,
          onSelected: (_) {
            setState(() {
              _useTailscale = true;
              _error = null;
            });
            if (_tsDevices == null && !_tsLoading) _loadTailscaleDevices();
          },
        ),
        const Spacer(),
        if (_useTailscale)
          TextButton(
            onPressed: _tsLoading ? null : _loadTailscaleDevices,
            child: Text(l.t('refresh')),
          ),
      ],
    );
  }

  Widget _portNote(BuildContext context) => Container(
        width: double.infinity,
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color: BeacleColors.surfaceHi,
          borderRadius: BorderRadius.circular(12),
          border: Border.all(color: BeacleColors.border),
        ),
        child: Text(
          context.l.f('wgOpenPortNote', {'port': effectiveWgPort(_port)}),
          style: TextStyle(fontSize: 11, color: BeacleColors.textDim, height: 1.45),
        ),
      );

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return AlertDialog(
      backgroundColor: BeacleColors.glassHi,
      title: Text(l.t('addServerTitle')),
      content: SizedBox(
        width: 520,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              _modeSwitch(context),
              const SizedBox(height: 12),
              if (!_useTailscale) ...[
                if (_created == null) ...[
                  Text(l.f('methodWgDetail', {'port': effectiveWgPort(_port)}),
                      style: TextStyle(fontSize: 11, color: BeacleColors.textDim, height: 1.35)),
                  const SizedBox(height: 10),
                  TextField(
                    controller: _name,
                    decoration: InputDecoration(labelText: l.t('addServerName'), isDense: true),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: _host,
                    decoration: InputDecoration(
                      labelText: l.t('addServerHost'),
                      hintText: l.t('addServerHostHint'),
                      isDense: true,
                    ),
                    onSubmitted: (_) => _busy ? null : _createWireGuard(),
                  ),
                  const SizedBox(height: 10),
                  WgPortField(
                    value: _port,
                    enabled: !_busy,
                    onChanged: (value) => setState(() => _port = value),
                    onSubmit: _createWireGuard,
                  ),
                  const SizedBox(height: 10),
                  if (parseWgPort(_port) != null) _portNote(context),
                ] else ...[
                  Text(l.t('wgInstallBody'),
                      style: TextStyle(fontSize: 12, color: BeacleColors.textDim, height: 1.45)),
                  const SizedBox(height: 10),
                  if (_installCmd != null) SecretCopyField(_installCmd!),
                  const SizedBox(height: 10),
                  _portNote(context),
                  const SizedBox(height: 10),
                  if (_waiting)
                    Row(children: [
                      const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2)),
                      const SizedBox(width: 8),
                      Text(l.t('wgWaiting'), style: TextStyle(fontSize: 12, color: BeacleColors.textDim)),
                    ]),
                  if (_online) Text(l.t('wgConnected'), style: TextStyle(fontSize: 12, color: BeacleColors.ok)),
                  if (_timedOut)
                    Text(l.f('wgTimeout', {'port': effectiveWgPort(_port)}), style: TextStyle(fontSize: 12, color: BeacleColors.err, height: 1.4)),
                ],
              ] else ...[
                Text(l.t('addTsOneCommand'),
                    style: TextStyle(fontSize: 12, color: BeacleColors.textDim, height: 1.45)),
                const SizedBox(height: 10),
                const AddVpsCommand(),
                const SizedBox(height: 12),
                tailscaleRequirementBanner(),
                const SizedBox(height: 12),
                if (_tsLoading)
                  const Padding(
                    padding: EdgeInsets.symmetric(vertical: 16),
                    child: Center(child: SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2))),
                  )
                else if (_tsError != null)
                  Text(_tsError!, style: TextStyle(fontSize: 12, color: BeacleColors.err, height: 1.4))
                else if (_tsDevices != null) ...[
                  Builder(builder: (ctx) {
                    final fresh = _newDevices(_tsDevices!);
                    if (fresh.isEmpty) {
                      return Text(tailscaleNoPeers,
                          style: TextStyle(fontSize: 12, color: BeacleColors.textDim, height: 1.45));
                    }
                    return SmoothListView(
                      shrinkWrap: true,
                      children: [
                        for (final d in fresh)
                          ListTile(
                            title: Text(d.name, style: const TextStyle(fontSize: 13)),
                            subtitle: Text(
                              [
                                if (d.ips.isNotEmpty) d.ips.first,
                                if (!d.online) l.t('svcOfflineLower'),
                                d.os,
                              ].where((s) => s.isNotEmpty).join(' · '),
                              style: TextStyle(fontSize: 11, fontFamily: 'Consolas', color: BeacleColors.textDim),
                            ),
                            trailing: _tsAdding == d.name
                                ? const SizedBox(width: 16, height: 16, child: CircularProgressIndicator(strokeWidth: 2))
                                : const Icon(Icons.add, size: 18),
                            onTap: _tsAdding != null ? null : () => _addTailscaleDevice(d),
                          ),
                      ],
                    );
                  }),
                ],
              ],
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(_error!, style: TextStyle(fontSize: 12, color: BeacleColors.err, height: 1.4)),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: Text(l.t('cancel'))),
        if (!_useTailscale && _created == null)
          SmallButton(l.t('addVps'),
              icon: Icons.add,
              onPressed: _busy || parseWgPort(_port) == null ? null : _createWireGuard),
        if (_online) TextButton(onPressed: () => Navigator.pop(context), child: Text(l.t('close'))),
      ],
    );
  }
}

class AddVpsCommand extends StatefulWidget {
  const AddVpsCommand({super.key});

  @override
  State<AddVpsCommand> createState() => _AddVpsCommandState();
}

class _AddVpsCommandState extends State<AddVpsCommand> {
  Future<String>? _cmd;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _cmd ??= context.read<AppState>().api.installCommand();
  }

  @override
  Widget build(BuildContext context) {
    final state = context.watch<AppState>();
    if (!state.connected) {
      return Text(context.l.t('avBackendOffline'), style: TextStyle(fontSize: 12, color: BeacleColors.textDim));
    }
    return FutureBuilder<String>(
      future: _cmd,
      builder: (ctx, snap) {
        if (snap.hasError) {
          final msg = snap.error is ApiException ? (snap.error as ApiException).message : '${snap.error}';
          return Text(msg, style: TextStyle(color: BeacleColors.err, fontSize: 12, height: 1.4));
        }
        if (!snap.hasData) return const SizedBox(width: 18, height: 18, child: CircularProgressIndicator(strokeWidth: 2));
        return CopyField(snap.data!);
      },
    );
  }
}

Future<bool> confirmDeleteVps(BuildContext context, Vps vps) async {
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text(context.l.t('avDeleteTitle')),
      content: Text(
        context.l.f('avDeleteBody', {'name': vps.name}),
        style: TextStyle(fontSize: 13, color: BeacleColors.textDim, height: 1.45),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(ctx, false), child: Text(context.l.t('cancel'))),
        FilledButton(onPressed: () => Navigator.pop(ctx, true), child: Text(context.l.t('delete'))),
      ],
    ),
  );
  return ok == true;
}
