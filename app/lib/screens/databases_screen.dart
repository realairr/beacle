import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../api/api_client.dart';
import '../api/file_transfer.dart';
import '../l10n/strings.dart';
import '../models/models.dart';
import '../native_dialogs.dart';
import '../state/app_state.dart';
import '../theme.dart';
import '../widgets/common.dart';
import '../widgets/tables.dart';

typedef Json = Map<String, dynamic>;

List<Json> _rows(Object? l) => ((l as List?) ?? const []).cast<Json>();
String _str(Json j, String k) => '${j[k] ?? ''}';
int _int(Json j, String k) => (j[k] as num?)?.toInt() ?? 0;

const _defaultDir = '/var/backups/beacle-db';

/// PostgreSQL and MariaDB/MySQL on every server: databases, users, backups.
/// Built only while its tab is open.
class DatabasesScreen extends StatefulWidget {
  const DatabasesScreen({super.key});

  @override
  State<DatabasesScreen> createState() => _DatabasesScreenState();
}

class _DatabasesScreenState extends State<DatabasesScreen> {
  // Kept between visits.
  static (String, String)? _selected;
  static int _tab = 0;

  /// What each server answered to GET databases; an error text otherwise.
  final Map<String, Json> _servers = {};
  final Map<String, String> _errors = {};
  bool _loading = true;
  Json? _detail;
  String? _detailError;
  String? _openDb;

  /// A copy on its way to or from this computer, or between servers.
  String? _transfer;
  bool _cancelTransfer = false;
  Timer? _timer;
  bool _polling = false;

  AppState get _state => context.read<AppState>();
  L get _l => L.read(context); // build() watches AppState; handlers may not
  ApiClient get _api => _state.api;
  String _path(String vps, String rest) => '/api/vps/$vps/agent/databases${rest.isEmpty ? '' : '/$rest'}';
  String _engine(String rest) => _path(_selected!.$1, 'engine/${Uri.encodeComponent(_selected!.$2)}${rest.isEmpty ? '' : '/$rest'}');

  @override
  void initState() {
    super.initState();
    _load();
    _timer = Timer.periodic(const Duration(seconds: 2), (_) => _poll());
  }

  @override
  void dispose() {
    _timer?.cancel();
    super.dispose();
  }

  Vps? _vps(String? id) => _state.vpsList.where((v) => v.id == id).firstOrNull;
  List<(Vps, Json)> get _engines => [
        for (final v in _state.vpsList)
          for (final e in _rows(_servers[v.id]?['engines'])) (v, e)
      ];
  (Vps, Json)? get _current =>
      _engines.where((e) => (e.$1.id, _str(e.$2, 'id')) == _selected).firstOrNull;

  Future<void> _load() async {
    final online = _state.vpsList.where((v) => v.online).toList();
    await Future.wait([for (final v in online) _loadServer(v)]);
    if (!mounted) return;
    setState(() {
      _servers.removeWhere((id, _) => !online.any((v) => v.id == id));
      _loading = false;
      if (_current == null) {
        final first = _engines.firstOrNull;
        _selected = first == null ? null : (first.$1.id, _str(first.$2, 'id'));
        _detail = null;
      }
    });
    await _loadDetail();
  }

  Future<void> _loadServer(Vps v) async {
    try {
      final r = await _api.get(_path(v.id, '')) as Json;
      if (mounted) {
        setState(() {
          _servers[v.id] = r;
          _errors.remove(v.id);
        });
      }
    } catch (e) {
      // An agent from before this screen does not know the route.
      final old = e is ApiException && e.status == 404;
      if (mounted) setState(() => _errors[v.id] = old ? _l.t('dbOldAgent') : '$e');
    }
  }

  Future<void> _loadDetail() async {
    final sel = _selected;
    if (sel == null || !mounted) return;
    try {
      final d = await _api.get(_engine('')) as Json;
      if (mounted && _selected == sel) {
        setState(() {
          _detail = d;
          _detailError = null;
        });
      }
    } catch (e) {
      if (mounted && _selected == sel) setState(() => _detailError = '$e');
    }
  }

  bool _busy(Json? server) => _rows(server?['jobs']).any((j) => j['running'] == true);

  /// Follows running jobs; when one ends, everything it touched is read again.
  Future<void> _poll() async {
    if (_polling) return;
    final busy = [for (final e in _servers.entries) if (_busy(e.value)) e.key];
    if (busy.isEmpty) return;
    _polling = true;
    try {
      for (final id in busy) {
        final jobs = await _api.get(_path(id, 'jobs'));
        if (!mounted) return;
        setState(() => _servers[id]!['jobs'] = jobs);
        final v = _vps(id);
        if (!_busy(_servers[id]) && v != null) {
          await _loadServer(v);
          await _loadDetail();
        }
      }
    } catch (_) {
      // The server went away; the next round tries again.
    } finally {
      _polling = false;
    }
  }

  void _select(Vps v, Json e) {
    setState(() {
      _selected = (v.id, _str(e, 'id'));
      _detail = null;
      _detailError = null;
      _openDb = null;
    });
    _loadDetail();
  }

  Future<dynamic> _post(String path, Object body) {
    _state.onUserAction();
    return _api.post(path, body: body);
  }

  /// A job was started: show it at once instead of on the next poll.
  void _started(String vps, Object? job) {
    if (!mounted || job is! Json) return;
    setState(() {
      final s = _servers[vps];
      if (s != null) s['jobs'] = [job, ..._rows(s['jobs']).where((j) => j['id'] != job['id'])];
    });
  }

  Future<void> _guard(Future<void> Function() f) async {
    try {
      await f();
    } catch (e) {
      if (mounted) showToast(context, '$e', error: true);
    }
  }

  // ------------------------------------------------------------------ backups

  /// Backups of the selected engine, wherever they are kept.
  List<Json> get _backups {
    final sel = _selected;
    final out = [
      for (final s in _servers.entries)
        for (final b in _rows(s.value['backups']))
          if (b['vps_id'] == sel?.$1 && b['engine'] == sel?.$2) {...b, 'stored_on': s.key}
    ];
    out.sort((a, b) => _str(b, 'made').compareTo(_str(a, 'made')));
    return out;
  }

  String _when(String iso) {
    final at = DateTime.tryParse(iso)?.toLocal();
    if (at == null) return '';
    String two(int n) => n.toString().padLeft(2, '0');
    final time = '${two(at.hour)}:${two(at.minute)}';
    final now = DateTime.now();
    final days = DateTime(now.year, now.month, now.day).difference(DateTime(at.year, at.month, at.day)).inDays;
    if (days == 0) return _l.f('dbToday', {'time': time});
    if (days == 1) return _l.f('dbYesterday', {'time': time});
    return '${at.year}-${two(at.month)}-${two(at.day)} $time';
  }

  /// Runs a job on [vps] to its end and returns it; throws its error.
  Future<Json> _finish(String vps, Json job) async {
    _started(vps, job);
    while (mounted) {
      await Future<void>.delayed(const Duration(seconds: 1));
      final jobs = _rows(await _api.get(_path(vps, 'jobs')));
      if (!mounted) break;
      final j = jobs.where((x) => x['id'] == job['id']).firstOrNull;
      if (j == null) throw _l.t('dbJobLost');
      if (j['running'] == true) continue;
      if (_str(j, 'error').isNotEmpty) throw _str(j, 'error');
      return j;
    }
    throw '';
  }

  /// Where [to] will take a file from [from]: address and one-time token.
  Future<Json> _announce(String from, String to, String dir) async {
    final ip = _str(_servers[from] ?? {}, 'tailnet_ip');
    if (ip.isEmpty || _str(_servers[to] ?? {}, 'tailnet_ip').isEmpty) throw _l.t('dbNoDirect');
    return await _post(_path(to, 'receive'), {'dir': dir, 'from': ip}) as Json;
  }

  Future<void> _backup([String? database]) async {
    final l = _l;
    final cur = _current;
    final dbs = _rows(_detail?['list']);
    if (cur == null || dbs.isEmpty) return;
    final (vps, engine) = cur;
    var db = database ?? _str(dbs.first, 'name');
    var other = false;
    final others = _state.vpsList.where((v) => v.id != vps.id && _servers.containsKey(v.id)).toList();
    String? target = others.firstOrNull?.id;
    final folder = TextEditingController(text: _defaultDir);
    final started = await showFormDialog<bool>(
      context,
      title: l.t('dbBackupTitle'),
      submit: l.t('dbBackUp'),
      cancel: l.t('cancel'),
      valid: () => folder.text.trim().startsWith('/') && (!other || target != null),
      fields: (ctx, set) {
        final places = _rows(_servers[other ? target : vps.id]?['places']);
        final mount = _mountOf(places, folder.text.trim());
        return [
          formField(
              l.t('dbFrom'),
              pickField(db, [
                for (final d in dbs)
                  (_str(d, 'name'), '${_str(d, 'name')}  ·  ${_title(engine)}, ${vps.name}  ·  ${fmtBytes(_int(d, 'size_bytes'))}')
              ], (v) => set(() => db = v ?? db))),
          formField(
              l.t('dbSaveTo'),
              chipSwitch([l.f('dbThisServer', {'name': vps.name}), l.t('dbOtherServer')], other ? 1 : 0,
                  (i) => set(() => other = i == 1))),
          if (other)
            formField(
                l.t('fsUploadServer'),
                others.isEmpty
                    ? Text(l.t('dbNoOther'), style: dimText)
                    : pickField(target, [for (final v in others) (v.id, v.name)], (v) => set(() => target = v))),
          formField(
              l.t('dbFolder'),
              TextField(
                  controller: folder,
                  style: const TextStyle(fontSize: 13),
                  decoration: const InputDecoration(isDense: true),
                  onChanged: (_) => set(() {}))),
          if (places.isNotEmpty)
            Text(
                '${l.t('dbDisks')}  ${[
                  for (final p in places) '${_str(p, 'path')}  ${l.f('dbFree', {'size': fmtBytes(_int(p, 'free_bytes'))})}'
                ].join('   ·   ')}',
                style: dimText),
          if (!other && mount != null && mount == _str(engine, 'data_mount')) ...[
            const SizedBox(height: 6),
            Text(l.t('dbSameDisk'), style: TextStyle(fontSize: 12, color: BeacleColors.warn)),
          ],
        ];
      },
      onSubmit: () async {
        final body = <String, dynamic>{'database': db, 'dir': folder.text.trim()};
        if (other) body['send'] = await _announce(vps.id, target!, folder.text.trim());
        _started(vps.id, await _post(_engine('backup'), body));
        return true;
      },
    );
    if (started == true && mounted) {
      setState(() => _tab = 2);
      if (other) _reloadWhenIdle(vps.id, target!);
    }
  }

  /// The disk [path] is on: the longest mount point that contains it.
  String? _mountOf(List<Json> places, String path) {
    String? best;
    for (final p in places) {
      final m = _str(p, 'path');
      final inside = m == '/' || path == m || path.startsWith('$m/');
      if (inside && m.length > (best?.length ?? 0)) best = m;
    }
    return best;
  }

  /// A backup sent elsewhere shows up in the other server's list.
  Future<void> _reloadWhenIdle(String from, String to) async {
    while (mounted && _busy(_servers[from])) {
      await Future<void>.delayed(const Duration(seconds: 1));
    }
    final v = mounted ? _vps(to) : null;
    if (v != null) await _loadServer(v);
  }

  Future<void> _download(Json b) => _guard(() async {
        final dest = await NativeDialogs.saveFile(_str(b, 'file'));
        if (dest == null || !mounted) return;
        await _transferring(_str(b, 'file'), (progress) async {
          if (await downloadFile(_api, _str(b, 'stored_on'), _str(b, 'path'), dest, progress) && mounted) {
            showToast(context, _l.f('fsDownloaded', {'name': _str(b, 'file')}));
          }
        });
      });

  Future<void> _transferring(String name, Future<void> Function(TransferProgress progress) f) async {
    _cancelTransfer = false;
    setState(() => _transfer = name);
    try {
      await f((done, total) {
        if (mounted) setState(() => _transfer = '$name  ${fmtBytes(done)} / ${fmtBytes(total)}');
        return mounted && !_cancelTransfer;
      });
    } finally {
      if (mounted) setState(() => _transfer = null);
    }
  }

  Future<void> _deleteBackup(Json b) async {
    final l = _l;
    final ok = await showFormDialog<bool>(
      context,
      title: l.f('dbDeleteBackup', {'name': _str(b, 'database'), 'when': _when(_str(b, 'made'))}),
      submit: l.t('delete'),
      cancel: l.t('cancel'),
      danger: true,
      fields: (_, __) => [Text(_str(b, 'path'), style: codeText)],
      onSubmit: () async {
        await _post(_path(_str(b, 'stored_on'), 'backups/delete'), {'path': _str(b, 'path')});
        return true;
      },
    );
    final v = ok == true && mounted ? _vps(_str(b, 'stored_on')) : null;
    if (v != null) await _loadServer(v);
  }

  /// The restore dialog. [source] is a listed backup, or a file given by hand:
  /// path, stored_on, and staged when it is a temporary upload.
  Future<void> _restore(Json source) async {
    final l = _l;
    final cur = _current;
    if (cur == null) return;
    final vps = cur.$1;
    final names = [for (final d in _rows(_detail?['list'])) _str(d, 'name')];
    final listed = source['made'] != null;
    final when = listed ? _when(_str(source, 'made')) : _str(source, 'file');
    final from = _str(source, 'database');
    String? target = names.contains(from) ? from : (listed ? null : names.firstOrNull);
    var replace = target != null && listed;
    final typed = TextEditingController();
    final copy = TextEditingController(text: _freeName(from.isEmpty ? 'restored' : '${from}_restored', names));
    if (!names.contains(from) && listed) copy.text = _freeName(from, names);
    await showFormDialog<bool>(
      context,
      title: listed ? l.f('dbRestoreTitle', {'name': from, 'when': when}) : l.f('dbRestoreFile', {'name': when}),
      submit: l.t('dbRestore'),
      cancel: l.t('cancel'),
      valid: () => replace ? target != null && typed.text.trim() == target : copy.text.trim().isNotEmpty,
      fields: (ctx, set) {
        Widget option(bool value, String title, String detail) => Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: InkWell(
                borderRadius: BorderRadius.circular(BeacleRadius.control),
                onTap: () => set(() => replace = value),
                child: Container(
                  width: double.infinity,
                  padding: const EdgeInsets.fromLTRB(12, 10, 12, 11),
                  decoration: BoxDecoration(
                    color: replace == value ? BeacleColors.selected : BeacleColors.card,
                    borderRadius: BorderRadius.circular(BeacleRadius.control),
                    border: Border.all(color: replace == value ? BeacleColors.borderGlow : BeacleColors.cardBorder),
                  ),
                  child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                    Icon(replace == value ? Icons.radio_button_checked : Icons.radio_button_off,
                        size: 15, color: BeacleColors.text),
                    const SizedBox(width: 10),
                    Expanded(
                        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                      Text(title, style: boldText),
                      const SizedBox(height: 3),
                      Text(detail, style: TextStyle(fontSize: 12, color: BeacleColors.text)),
                    ])),
                  ]),
                ),
              ),
            );
        final db = target ?? '';
        final args = {'db': db, 'when': when, 'copy': copy.text.trim()};
        final steps = replace
            ? [l.f('dbStepSafety', args), l.f('dbStepOut', args), l.f('dbStepBack', args)]
            : [l.f('dbStepCopy', args), l.t('dbStepUntouched')];
        return [
          Text(l.f('dbStoredIn', {'where': _where(source)}), style: dimText),
          const SizedBox(height: 10),
          if (names.isNotEmpty)
            option(true, listed && target != null ? l.f('dbGoBack', args) : l.t('dbGoBackAny'), l.f('dbGoBackHint', {...args, 'db': db.isEmpty ? '…' : db})),
          option(false, l.t('dbJustLook'), l.t('dbJustLookHint')),
          if (replace && (!listed || !names.contains(from)))
            formField(l.t('dbDatabase'), pickField(target, [for (final n in names) (n, n)], (v) => set(() => target = v))),
          const SizedBox(height: 8),
          Text(l.t('dbWhatHappens'), style: dimText),
          const SizedBox(height: 6),
          for (final (i, t) in steps.indexed)
            Padding(padding: const EdgeInsets.only(bottom: 4), child: Text('${i + 1}.  $t', style: cellText)),
          // Beacle's own backups too: they hold functions the apps wrote.
          Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(l.t('dbTrustFile'), style: TextStyle(fontSize: 12, color: BeacleColors.warn))),
          const SizedBox(height: 12),
          Text(replace ? l.f('dbTypeToConfirm', {'name': db}) : l.t('dbNewDbName'), style: dimText),
          const SizedBox(height: 6),
          TextField(
              key: ValueKey(replace),
              controller: replace ? typed : copy,
              style: const TextStyle(fontSize: 13),
              decoration: const InputDecoration(isDense: true),
              onChanged: (_) => set(() {})),
        ];
      },
      onSubmit: () async {
        final body = {
          'path': _str(source, 'path'),
          'replace': replace,
          'database': replace ? target : copy.text.trim(),
          'staged': source['staged'] == true,
        };
        final on = _str(source, 'stored_on');
        if (on == vps.id) {
          _started(vps.id, await _post(_engine('restore'), body));
        } else {
          // From another server: straight over, then restored from there.
          final send = await _announce(on, vps.id, '');
          final job = await _post(_path(on, 'backups/send'), {...send, 'path': _str(source, 'path')}) as Json;
          unawaited(_guard(() async {
            final sent = await _finish(on, job);
            body
              ..['path'] = (sent['backup'] as Map)['path']
              ..['staged'] = true;
            if (mounted) _started(vps.id, await _post(_engine('restore'), body));
          }));
        }
        return true;
      },
    );
    if (mounted) setState(() => _tab = 2);
  }

  String _freeName(String base, List<String> taken) {
    var name = base.replaceAll(RegExp(r'[^A-Za-z0-9_-]'), '_');
    if (!RegExp(r'^[A-Za-z_]').hasMatch(name)) name = 'db_$name';
    if (name.length > 28) name = name.substring(0, 28);
    final first = name;
    for (var i = 2; taken.contains(name); i++) {
      name = '${first}_$i';
    }
    return name;
  }

  String _where(Json b) {
    final p = _str(b, 'path');
    final slash = p.lastIndexOf('/');
    if (b['staged'] == true) return _l.t('dbThisPc');
    return '${_vps(_str(b, 'stored_on'))?.name ?? '?'} · ${slash > 0 ? p.substring(0, slash) : p}';
  }

  Future<void> _fromFile() async {
    final l = _l;
    final vps = _current?.$1;
    if (vps == null) return;
    var onServer = false;
    var server = vps.id;
    final path = TextEditingController();
    final source = await showFormDialog<Json>(
      context,
      title: l.t('dbFromFile'),
      submit: l.t('continueBtn'),
      cancel: l.t('cancel'),
      valid: () => !onServer || path.text.trim().startsWith('/'),
      fields: (ctx, set) => [
        formField(l.t('dbWhereFile'),
            chipSwitch([l.t('dbThisPc'), l.t('dbOnServer')], onServer ? 1 : 0, (i) => set(() => onServer = i == 1))),
        if (onServer) ...[
          formField(
              l.t('fsUploadServer'),
              pickField(server, [
                for (final v in _state.vpsList)
                  if (_servers.containsKey(v.id)) (v.id, v.name)
              ], (v) => set(() => server = v ?? server))),
          formField(
              l.t('dbFilePath'),
              TextField(
                  controller: path,
                  style: const TextStyle(fontSize: 13),
                  decoration: const InputDecoration(isDense: true, hintText: '/mnt/old-disk/shop.sql.gz'),
                  onChanged: (_) => set(() {}))),
        ],
        Text(l.t('dbFileKinds'), style: dimText),
      ],
      onSubmit: () async {
        if (onServer) {
          final p = path.text.trim();
          return {'path': p, 'stored_on': server, 'file': p.split('/').last};
        }
        final file = (await NativeDialogs.openFiles()).firstOrNull;
        return file == null ? <String, dynamic>{} : {'local': file, 'file': file.split(RegExp(r'[\\/]')).last};
      },
    );
    if (source == null || source.isEmpty || !mounted) return;
    if (source['local'] == null) return _restore(source);
    await _guard(() async {
      final dir = (await _post(_path(vps.id, 'staging'), const {}) as Json)['path'];
      final dest = '$dir/${DateTime.now().millisecondsSinceEpoch}_${_str(source, 'file').replaceAll(RegExp(r'[^A-Za-z0-9_.-]'), '_')}';
      var whole = false;
      await _transferring(_str(source, 'file'), (progress) async {
        whole = await uploadFile(_api, vps.id, File(_str(source, 'local')), dest, progress);
      });
      if (whole && mounted) {
        await _restore({'path': dest, 'stored_on': vps.id, 'file': source['file'], 'staged': true});
      }
    });
  }

  // ------------------------------------------------------- databases and users

  (String, int) _reach(Vps vps, Json e) {
    final port = _int(e, 'port');
    final inner = e['kind'] == 'postgres' ? 5432 : 3306;
    return switch (_str(e, 'exposure')) {
      'local' => ('127.0.0.1', port),
      'private' => (_str(e, 'address'), port),
      'public' => (_str(e, 'address').isNotEmpty ? _str(e, 'address') : (vps.publicIp.isNotEmpty ? vps.publicIp : vps.host), port),
      // Not published: other containers on the same network use its name.
      _ => _str(e, 'container').isNotEmpty ? (_str(e, 'container'), inner) : ('localhost', port == 0 ? inner : port),
    };
  }

  String _address(Vps vps, Json e, String user, String db, [String? password]) {
    final (host, port) = _reach(vps, e);
    final at = user.lastIndexOf('@');
    final name = Uri.encodeComponent(e['kind'] == 'postgres' || at < 1 ? user : user.substring(0, at));
    return '${e['kind'] == 'postgres' ? 'postgresql' : 'mysql'}://$name${password == null ? '' : ':$password'}'
        '@${host.contains(':') ? '[$host]' : host}:$port/${Uri.encodeComponent(db)}';
  }

  Future<void> _showPassword(Json cred, String db) async {
    final l = _l;
    final cur = _current;
    if (_str(cred, 'password').isEmpty || cur == null) return;
    await showSecretOnce(context, title: l.f('dbPasswordFor', {'name': _str(cred, 'user')}), lines: [
      (l.t('sshHostPassword'), _str(cred, 'password')),
      if (db.isNotEmpty) (l.t('dbFullAddress'), _address(cur.$1, cur.$2, _str(cred, 'user'), db, _str(cred, 'password'))),
    ]);
  }

  List<Json> get _people => _rows(_detail?['users']).where((u) => u['system'] != true).toList();

  Future<void> _newDatabase() async {
    final l = _l;
    final name = TextEditingController(), user = TextEditingController();
    var fresh = true;
    var edited = false;
    String? owner = _people.isEmpty ? null : _str(_people.first, 'name');
    final cred = await showFormDialog<Json>(
      context,
      title: l.t('dbNewDatabase'),
      submit: l.t('dbCreate'),
      cancel: l.t('cancel'),
      valid: () => name.text.trim().isNotEmpty && (fresh ? user.text.trim().isNotEmpty : owner != null),
      fields: (ctx, set) => [
        formField(
            l.t('serverName'),
            TextField(
                controller: name,
                autofocus: true,
                style: const TextStyle(fontSize: 13),
                decoration: const InputDecoration(isDense: true),
                onChanged: (v) => set(() {
                      if (!edited) user.text = v;
                    }))),
        formField(l.t('dbWhoUses'),
            chipSwitch([l.t('dbNewUser'), l.t('dbExistingUser')], fresh ? 0 : 1, (i) => set(() => fresh = i == 0))),
        if (fresh)
          formField(
              l.t('sshHostUser'),
              TextField(
                  controller: user,
                  style: const TextStyle(fontSize: 13),
                  decoration: const InputDecoration(isDense: true),
                  onChanged: (_) => set(() => edited = true)))
        else
          formField(l.t('sshHostUser'),
              pickField(owner, [for (final u in _people) (_str(u, 'name'), _str(u, 'name'))], (v) => set(() => owner = v))),
        if (fresh) Text(l.t('dbStrongPassword'), style: dimText),
      ],
      onSubmit: () async => await _post(
              _engine('databases'), {'name': name.text.trim(), 'owner': fresh ? user.text.trim() : owner, 'new_user': fresh})
          as Json,
    );
    if (cred == null || !mounted) return;
    await _showPassword(cred, name.text.trim());
    await _load();
  }

  static const _levels = ['none', 'read', 'full'];

  String _level(String s) => switch (s) {
        'owner' => _l.t('dbOwner'),
        'read' => _l.t('dbRead'),
        'full' => _l.t('dbFull'),
        'custom' => _l.t('dbCustom'),
        _ => _l.t('dbNone'),
      };

  /// New user, or the access of an existing one.
  Future<void> _userDialog([Json? user]) async {
    final l = _l;
    final name = TextEditingController(text: user == null ? '' : _str(user, 'name'));
    final before = {for (final a in _rows(user?['access'])) _str(a, 'database'): _str(a, 'level')};
    final now = <String, String>{};
    final cred = await showFormDialog<Json>(
      context,
      title: user == null ? l.t('dbNewUser') : l.f('dbAccessOf', {'name': name.text}),
      submit: user == null ? l.t('dbCreate') : l.t('save'),
      cancel: l.t('cancel'),
      valid: () => name.text.trim().isNotEmpty,
      fields: (ctx, set) => [
        if (user == null)
          formField(
              l.t('serverName'),
              TextField(
                  controller: name,
                  autofocus: true,
                  style: const TextStyle(fontSize: 13),
                  decoration: const InputDecoration(isDense: true),
                  onChanged: (_) => set(() {}))),
        Text(l.t('dbAccess'), style: dimText),
        const SizedBox(height: 8),
        for (final d in _rows(_detail?['list']))
          Padding(
            padding: const EdgeInsets.only(bottom: 8),
            child: Builder(builder: (_) {
              final db = _str(d, 'name');
              final level = now[db] ?? before[db] ?? 'none';
              return Row(children: [
                Expanded(child: cell(db)),
                if (level == 'owner')
                  Tag(_level(level))
                else ...[
                  if (level == 'custom') Tag(_level(level)),
                  for (final x in _levels)
                    Padding(
                        padding: const EdgeInsets.only(left: 6),
                        child: TabChip(label: _level(x), selected: level == x, onTap: () => set(() => now[db] = x))),
                ],
              ]);
            }),
          ),
        if (user == null) Text(l.t('dbStrongPassword'), style: dimText),
      ],
      onSubmit: () async => await _post(_engine(user == null ? 'users' : 'users/access'), {
        'name': name.text.trim(),
        'access': [for (final e in now.entries) {'database': e.key, 'level': e.value}],
      }) as Json,
    );
    if (cred == null || !mounted) return;
    if (user == null) {
      await _showPassword(cred, now.entries.where((e) => e.value != 'none').firstOrNull?.key ?? '');
    }
    await _loadDetail();
  }

  Future<void> _setAccess(String db, String user, String level) => _guard(() async {
        await _post(_engine('users/access'), {
          'name': user,
          'access': [
            {'database': db, 'level': level}
          ],
        });
        await _loadDetail();
      });

  Future<void> _newPassword(Json u) async {
    final l = _l;
    final cred = await showFormDialog<Json>(
      context,
      title: l.f('dbNewPasswordFor', {'name': _str(u, 'name')}),
      submit: l.t('dbNewPassword'),
      cancel: l.t('cancel'),
      fields: (_, __) => [Text(l.t('dbNewPasswordHint'), style: cellText)],
      onSubmit: () async => await _post(_engine('users/password'), {'name': _str(u, 'name')}) as Json,
    );
    if (cred != null && mounted) {
      await _showPassword(cred, _str(_rows(u['access']).firstOrNull ?? {}, 'database'));
    }
  }

  Future<void> _deleteUser(Json u) async {
    final l = _l;
    final ok = await showFormDialog<bool>(
      context,
      title: l.f('dbDeleteUser', {'name': _str(u, 'name')}),
      submit: l.t('delete'),
      cancel: l.t('cancel'),
      danger: true,
      fields: (_, __) => [Text(l.t('dbDeleteUserHint'), style: cellText)],
      onSubmit: () async {
        await _post(_engine('users/delete'), {'name': _str(u, 'name')});
        return true;
      },
    );
    if (ok == true) await _loadDetail();
  }

  Future<void> _deleteDatabase(String db) async {
    final l = _l;
    final typed = TextEditingController();
    await showFormDialog<bool>(
      context,
      title: l.f('dbDeleteDb', {'name': db}),
      submit: l.t('delete'),
      cancel: l.t('cancel'),
      danger: true,
      valid: () => typed.text.trim() == db,
      fields: (_, set) => [
        Text(l.f('dbDeleteDbHint', {'dir': _defaultDir}), style: cellText),
        const SizedBox(height: 14),
        formField(
            l.f('dbTypeToConfirm', {'name': db}),
            TextField(
                controller: typed,
                autofocus: true,
                style: const TextStyle(fontSize: 13),
                decoration: const InputDecoration(isDense: true),
                onChanged: (_) => set(() {}))),
      ],
      onSubmit: () async {
        _started(_selected!.$1, await _post(_engine('databases/delete'), {'name': db}));
        return true;
      },
    );
  }

  // --------------------------------------------------------------------- view

  String _title(Json e) => '${_str(e, 'name')} ${_str(e, 'version')}'.trim();

  @override
  Widget build(BuildContext context) {
    context.watch<AppState>();
    final l = _l;
    if (_loading) return const Center(child: CircularProgressIndicator(strokeWidth: 2));
    final engines = _engines;
    final found = {for (final (v, _) in engines) v.id}.length;
    return Row(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Container(
        width: 232,
        decoration: BoxDecoration(border: Border(right: BorderSide(color: BeacleColors.panelBorder))),
        child: SmoothListView(padding: const EdgeInsets.fromLTRB(16, 12, 12, 16), children: [
          Row(children: [
            Expanded(child: Text(l.f('dbFoundOn', {'n': found, 'total': _state.vpsList.length}), style: dimText)),
            IconButton(
                icon: const Icon(Icons.refresh, size: 16),
                tooltip: l.t('refresh'),
                visualDensity: VisualDensity.compact,
                onPressed: _load),
          ]),
          const SizedBox(height: 6),
          for (final (v, e) in engines) _engineCard(v, e),
          for (final e in _errors.entries)
            if (_vps(e.key) != null)
              Padding(
                padding: const EdgeInsets.only(top: 6),
                child: Text('${_vps(e.key)!.name}: ${e.value}', style: dimText.copyWith(fontSize: 11)),
              ),
        ]),
      ),
      Expanded(
        child: _current == null
            ? Center(child: Text(l.t('dbNothing'), style: dimText, textAlign: TextAlign.center))
            : _body(_current!.$1, _current!.$2),
      ),
    ]);
  }

  Widget _engineCard(Vps v, Json e) {
    final l = _l;
    final selected = (v.id, _str(e, 'id')) == _selected;
    final box = _str(e, 'container');
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: InkWell(
        borderRadius: BorderRadius.circular(BeacleRadius.control),
        onTap: () => _select(v, e),
        child: Container(
          padding: const EdgeInsets.fromLTRB(12, 10, 12, 11),
          decoration: BoxDecoration(
            color: selected ? BeacleColors.selected : BeacleColors.card,
            borderRadius: BorderRadius.circular(BeacleRadius.control),
            border: Border.all(color: selected ? BeacleColors.borderGlow : BeacleColors.cardBorder),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              StatusDot(_str(e, 'error').isEmpty ? 'online' : 'offline', size: 7),
              const SizedBox(width: 8),
              Expanded(child: cell(_title(e), boldText)),
            ]),
            const SizedBox(height: 4),
            Text(v.name, style: TextStyle(fontSize: 12, color: BeacleColors.text)),
            const SizedBox(height: 2),
            Text(
                '${box.isEmpty ? l.t('dbSystemService') : l.f('dbContainer', {'name': box})} · ${l.f('dbCount', {'n': _int(e, 'databases')})}',
                style: TextStyle(fontSize: 11, color: selected ? BeacleColors.text : BeacleColors.textDim)),
          ]),
        ),
      ),
    );
  }

  Widget _body(Vps vps, Json e) {
    final l = _l;
    final d = _detail;
    final error = _detailError ?? _str(e, 'error');
    final (reach, color) = switch (_str(e, 'exposure')) {
      'public' => (l.t('dbReachPublic'), BeacleColors.warn),
      'private' => (l.t('dbReachPrivate'), BeacleColors.ok),
      'local' => (l.t('dbReachLocal'), BeacleColors.ok),
      _ => (l.t('dbReachNone'), BeacleColors.ok),
    };
    final box = _str(e, 'container');
    final disk = (d?['disk_percent'] as num?)?.toDouble() ?? 0;
    return SmoothListView(padding: const EdgeInsets.all(16), children: [
      Row(children: [
        Flexible(
            child: Text(_title(e), style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600, color: BeacleColors.text))),
        const SizedBox(width: 10),
        Tooltip(message: l.t('dbReachHint'), child: Tag(reach, color: color)),
        const Spacer(),
        if (box.isNotEmpty)
          SmallButton(l.t('actLogs'),
              icon: Icons.article_outlined,
              onPressed: () => showLogsDialog(context, box, () => _api.dockerLogs(vps.id, box))),
      ]),
      const SizedBox(height: 14),
      if (error.isNotEmpty) Text(error, style: TextStyle(fontSize: 12.5, color: BeacleColors.err)),
      if (d == null && error.isEmpty)
        const Padding(padding: EdgeInsets.all(40), child: Center(child: CircularProgressIndicator(strokeWidth: 2))),
      if (d != null) ...[
        StatTiles([
          (l.t('dbData'), fmtBytes(_int(d, 'data_bytes')), null),
          (l.t('dbConnections'), l.f('dbOf', {'n': _int(d, 'connections'), 'max': _int(d, 'max_connections')}), null),
          (l.t('dbRunningFor'), l.uptime(_int(d, 'uptime_seconds')), null),
          (l.f('dbDiskOn', {'name': vps.name}), l.f('dbDiskFull', {'n': disk.round()}), disk >= 85 ? BeacleColors.warn : null),
        ]),
        const SizedBox(height: 14),
        Row(children: [
          for (final (i, label, n) in [
            (0, l.t('navDatabases'), _rows(d['list']).length),
            (1, l.t('dbUsers'), _rows(d['users']).length),
            (2, l.t('dbBackups'), _backups.length),
          ])
            Padding(
                padding: const EdgeInsets.only(right: 6),
                child: TabChip(label: label, count: n, selected: _tab == i, onTap: () => setState(() => _tab = i))),
        ]),
        const SizedBox(height: 8),
        ..._banners(vps),
        [_dbList, _users, _backupList][_tab](vps, e, d),
      ],
    ]);
  }

  /// Running work on this engine, its last failure and, after a restore, the
  /// way back.
  List<Widget> _banners(Vps vps) {
    final l = _l;
    Widget banner(Widget lead, String title, String detail, [Widget? action]) => Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.fromLTRB(16, 12, 12, 12),
          decoration: BoxDecoration(
            color: BeacleColors.card,
            borderRadius: BorderRadius.circular(BeacleRadius.card),
            border: Border.all(color: BeacleColors.borderGlow),
          ),
          child: Row(children: [
            lead,
            const SizedBox(width: 12),
            Expanded(
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(title, style: boldText),
                if (detail.isNotEmpty) ...[const SizedBox(height: 2), Text(detail, style: dimText)],
              ]),
            ),
            if (action != null) ...[const SizedBox(width: 12), action],
          ]),
        );
    const spinner = SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2));
    final out = <Widget>[
      if (_transfer != null)
        banner(spinner, _transfer!, l.t('dbKeepOpen'), SmallButton(l.t('cancel'), onPressed: () => _cancelTransfer = true)),
    ];
    for (final s in _servers.entries) {
      for (final j in _rows(s.value['jobs'])) {
        final mine = s.key == vps.id && j['engine'] == _selected?.$2;
        final sending = j['kind'] == 'send' && j['running'] == true;
        if (!mine && !sending) continue;
        final db = _str(j, 'database');
        if (j['running'] == true) {
          final title = l.f(
              switch (j['kind']) {
                'restore' => 'dbRestoring',
                'delete' => 'dbDeleting',
                'send' => 'dbSending',
                _ => 'dbBackingUp',
              },
              {'name': db});
          final phase = [
            if (_str(j, 'phase').isNotEmpty) l.t('dbPhase_${j['phase']}'),
            if (_int(j, 'bytes') > 0) fmtBytes(_int(j, 'bytes')),
          ].join(' ');
          out.add(banner(
              spinner,
              title,
              [if (phase.isNotEmpty) '$phase.', l.t('dbKeepsGoing')].join(' '),
              SmallButton(l.t('cancel'), onPressed: () => _guard(() => _post(_path(s.key, 'jobs/${j['id']}/cancel'), const {})))));
          continue;
        }
        final ended = DateTime.tryParse(_str(j, 'ended'));
        if (ended == null || DateTime.now().toUtc().difference(ended).inMinutes > 30) continue;
        // Only the newest finished job says anything.
        if (out.length > (_transfer == null ? 0 : 1)) break;
        if (_str(j, 'error').isNotEmpty) {
          out.add(banner(Icon(Icons.error_outline, size: 16, color: BeacleColors.err),
              l.f('dbFailed_${j['kind'] == 'send' ? 'backup' : j['kind']}', {'name': db}), _str(j, 'error')));
        } else if (j['kind'] == 'restore') {
          final safety = j['backup'] as Json?;
          final roles = ((j['new_roles'] as List?) ?? const []).join(', ');
          out.add(banner(
              Icon(Icons.check_circle_outline, size: 16, color: BeacleColors.ok),
              l.f(safety == null ? 'dbRestoredCopy' : 'dbRestoredBack', {'name': db}),
              [
                if (safety != null) l.t('dbSafetyKept'),
                if (roles.isNotEmpty) l.f('dbRolesAdded', {'names': roles}),
              ].join(' '),
              safety == null
                  ? null
                  : SmallButton(l.t('dbUndo'), onPressed: () => _restore({...safety, 'stored_on': vps.id}))));
        }
        break;
      }
    }
    return out;
  }

  Widget _dbList(Vps vps, Json e, Json d) {
    final l = _l;
    final pg = e['kind'] == 'postgres';
    final last = <String, String>{};
    for (final b in _backups.reversed) {
      last[_str(b, 'database')] = _str(b, 'made');
    }
    bool stale(String db) =>
        last[db] == null || DateTime.now().difference(DateTime.tryParse(last[db]!) ?? DateTime(2000)).inDays >= 7;
    return Column(children: [
      SectionHead(l.t('navDatabases'),
          actions: [SmallButton(l.t('dbNewDatabase'), icon: Icons.add, onPressed: _newDatabase)]),
      TableCard(
        flex: pg ? const [4, 2, 3, 2, 3] : const [4, 2, 2, 3],
        columns: [
          l.t('serverName'), l.t('dbSize'), if (pg) l.t('dbOwnerCol'), l.t('dbConnections'), l.t('dbLastBackup'),
        ],
        actions: 84,
        empty: l.t('dbNoDatabases'),
        rows: [
          for (final db in _rows(d['list']))
            TableRowData(
              [
                cell(_str(db, 'name'), boldText),
                cell(fmtBytes(_int(db, 'size_bytes'))),
                if (pg) cell(_str(db, 'owner')),
                cell('${_int(db, 'connections')}'),
                cell(last[_str(db, 'name')] == null ? l.t('dbNever') : _when(last[_str(db, 'name')]!),
                    TextStyle(fontSize: 12.5, color: stale(_str(db, 'name')) ? BeacleColors.warn : BeacleColors.textDim)),
              ],
              onTap: () => setState(() => _openDb = _openDb == _str(db, 'name') ? null : _str(db, 'name')),
              actions: Row(mainAxisSize: MainAxisSize.min, children: [
                rowIcon(Icons.save_outlined, l.t('dbBackUpNow'), () => _backup(_str(db, 'name'))),
                rowIcon(Icons.delete_outline, l.t('delete'), () => _deleteDatabase(_str(db, 'name')), danger: true),
              ]),
              under: _openDb == _str(db, 'name') ? _access(vps, e, db) : null,
            ),
        ],
      ),
    ]);
  }

  Widget _access(Vps vps, Json e, Json db) {
    final l = _l;
    final name = _str(db, 'name');
    final access = _rows(db['access']);
    final rest = _people.where((u) => !access.any((a) => a['user'] == u['name'])).toList();
    PopupMenuButton<String> menu(Widget child, void Function(String) onPick, List<(String, String)> items) =>
        PopupMenuButton<String>(
          tooltip: '',
          color: BeacleColors.surfaceHi,
          onSelected: onPick,
          itemBuilder: (_) => [
            for (final (v, t) in items) PopupMenuItem(value: v, height: 34, child: Text(t, style: const TextStyle(fontSize: 12.5)))
          ],
          child: child,
        );
    Widget chip(Json a) {
      final owner = a['level'] == 'owner';
      final box = Container(
        padding: const EdgeInsets.fromLTRB(10, 6, 8, 6),
        decoration: BoxDecoration(
          color: BeacleColors.surfaceHi,
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: BeacleColors.borderGlow),
        ),
        child: Row(mainAxisSize: MainAxisSize.min, children: [
          Text(_str(a, 'user'), style: cellText.copyWith(fontWeight: FontWeight.w600)),
          const SizedBox(width: 8),
          Text(_level(_str(a, 'level')), style: dimText),
          if (!owner) Icon(Icons.expand_more, size: 14, color: BeacleColors.textDim),
        ]),
      );
      return owner ? box : menu(box, (v) => _setAccess(name, _str(a, 'user'), v), [for (final x in _levels) (x, _level(x))]);
    }

    final who = access.where((a) => a['level'] == 'owner').firstOrNull ?? access.firstOrNull;
    return Container(
      width: double.infinity,
      margin: const EdgeInsets.fromLTRB(12, 0, 12, 12),
      padding: const EdgeInsets.fromLTRB(14, 12, 14, 12),
      decoration: BoxDecoration(
        color: BeacleColors.panel,
        borderRadius: BorderRadius.circular(BeacleRadius.control),
        border: Border.all(color: BeacleColors.cardBorder),
      ),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(l.t('dbWhoHas'), style: dimText),
        const SizedBox(height: 8),
        Wrap(spacing: 8, runSpacing: 8, crossAxisAlignment: WrapCrossAlignment.center, children: [
          for (final a in access) chip(a),
          if (rest.isNotEmpty)
            menu(
                IgnorePointer(child: SmallButton(l.t('dbGiveAccess'), icon: Icons.person_add_alt, onPressed: () {})),
                (u) => _setAccess(name, u, 'read'),
                [for (final u in rest) (_str(u, 'name'), '${_str(u, 'name')} · ${_level('read')}')])
          else if (access.isEmpty)
            Text(l.t('dbNobody'), style: dimText),
        ]),
        const SizedBox(height: 14),
        Text(l.t('dbAddress'), style: dimText),
        const SizedBox(height: 6),
        CopyField(_address(vps, e, who == null ? 'user' : _str(who, 'user'), name)),
      ]),
    );
  }

  Widget _users(Vps vps, Json e, Json d) {
    final l = _l;
    return Column(children: [
      SectionHead(l.t('dbUsers'), actions: [SmallButton(l.t('dbNewUser'), icon: Icons.add, onPressed: _userDialog)]),
      TableCard(
        flex: const [3, 6, 2],
        columns: [l.t('sshHostUser'), l.t('dbAccess'), l.t('dbConnections')],
        actions: 124,
        rows: [
          for (final u in _rows(d['users']))
            if (u['system'] == true)
              TableRowData([
                Row(children: [
                  Flexible(child: cell(_str(u, 'name'), boldText)),
                  const SizedBox(width: 8),
                  Icon(Icons.lock_outline, size: 13, color: BeacleColors.textDim),
                ]),
                cell(l.t('dbSystemAccount'), dimText),
                cell('${_int(u, 'connections')}'),
              ])
            else
              TableRowData(
                [
                  cell(_str(u, 'name'), boldText),
                  SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: Row(children: [
                      if (_rows(u['access']).isEmpty) Text(_level('none'), style: dimText),
                      for (final a in _rows(u['access']))
                        Padding(
                            padding: const EdgeInsets.only(right: 6),
                            child: Tag('${_str(a, 'database')} · ${_level(_str(a, 'level'))}')),
                    ]),
                  ),
                  cell('${_int(u, 'connections')}'),
                ],
                actions: Row(mainAxisSize: MainAxisSize.min, children: [
                  rowIcon(Icons.key_outlined, l.t('dbNewPassword'), () => _newPassword(u)),
                  rowIcon(Icons.tune, l.t('dbAccess'), () => _userDialog(u)),
                  rowIcon(Icons.delete_outline, l.t('delete'), () => _deleteUser(u), danger: true),
                ]),
              ),
        ],
      ),
    ]);
  }

  Widget _backupList(Vps vps, Json e, Json d) {
    final l = _l;
    return Column(children: [
      SectionHead(l.t('dbBackups'), actions: [
        SmallButton(l.t('dbFromFile'), icon: Icons.upload_outlined, onPressed: _transfer == null ? _fromFile : null),
        SmallButton(l.t('dbBackUpNow'), icon: Icons.save_outlined, onPressed: _rows(d['list']).isEmpty ? null : _backup),
      ]),
      TableCard(
        flex: const [3, 4, 2, 5, 3],
        columns: [l.t('dbDatabase'), l.t('dbMade'), l.t('dbSize'), l.t('dbStoredCol'), l.t('dbWhy')],
        actions: 200,
        empty: l.t('dbNoBackups'),
        rows: [
          for (final b in _backups)
            TableRowData(
              [
                cell(_str(b, 'database'), boldText),
                cell(_when(_str(b, 'made'))),
                cell(fmtBytes(_int(b, 'size'))),
                cell(_where(b)),
                cell(l.t('dbWhy_${b['reason']}'), dimText),
              ],
              actions: Row(mainAxisSize: MainAxisSize.min, children: [
                SmallButton(l.t('dbRestore'), icon: Icons.settings_backup_restore, onPressed: () => _restore(b)),
                const SizedBox(width: 6),
                rowIcon(Icons.download_outlined, l.t('dbDownload'), _transfer == null ? () => _download(b) : null),
                rowIcon(Icons.delete_outline, l.t('delete'), () => _deleteBackup(b), danger: true),
              ]),
            ),
        ],
      ),
    ]);
  }
}
