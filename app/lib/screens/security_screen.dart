import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../api/api_client.dart';
import '../l10n/strings.dart';
import '../models/models.dart';
import '../state/app_state.dart';
import '../theme.dart';
import '../widgets/common.dart';
import '../widgets/firewall_dialog.dart';
import '../widgets/server_page.dart';
import '../widgets/tables.dart';
import '../widgets/temp_login_dialog.dart';

/// Who gets into a server, who tries to, and who may.
class SecurityScreen extends StatelessWidget {
  const SecurityScreen({super.key});

  static Future<Json> _load(ApiClient api, Vps vps) async => await api.get('/api/vps/${vps.id}/agent/security') as Json;

  static Future<dynamic> _post(BuildContext context, ServerView<Json> v, String path, Object body) =>
      context.read<AppState>().api.post('/api/vps/${v.vps.id}/agent/security/$path', body: body);

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return ServerPage<Json>(hint: l.t('scFilter'), load: _load, tabs: [
      ServerTab(l.t('scLogins'), _logins),
      ServerTab(l.t('scBans'), _bans, count: (d) => rowsOf((d['fail2ban'] as Json)['bans']).length),
      ServerTab(l.t('scPeople'), _people, count: (d) => rowsOf(d['users']).length),
    ]);
  }

  static DateTime? _at(Json j, String k) => DateTime.tryParse(strOf(j, k))?.toLocal();
  static String _ago(L l, Json j, String k) => switch (_at(j, k)) { null => '', final t => l.ago(t) };

  /// Fail2Ban's jail for SSH, or null when Fail2Ban cannot ban here.
  static String? _sshJail(Json data) {
    final f = data['fail2ban'] as Json;
    if (f['running'] != true || strOf(f, 'error').isNotEmpty) return null;
    return rowsOf(f['jails']).map((j) => strOf(j, 'name')).where((n) => n.startsWith('sshd')).firstOrNull;
  }

  /// Bans with Fail2Ban, or offers a firewall rule where there is none.
  static Future<void> _ban(BuildContext context, ServerView<Json> v, String address) async {
    final jail = _sshJail(v.data);
    if (jail != null) return v.change(context, () => _post(context, v, 'bans', {'jail': jail, 'address': address}));
    final done = await showFirewallRuleDialog(context,
        vpsId: v.vps.id, vpsName: v.vps.name, action: 'deny', source: address);
    if (done) await v.reload();
  }

  static List<Widget> _logins(BuildContext context, ServerView<Json> v) {
    final l = context.l;
    final ssh = v.data['ssh'] as Json, f2b = v.data['fail2ban'] as Json;
    final error = [strOf(ssh, 'error'), strOf(v.data, 'log_error')].where((s) => s.isNotEmpty).join('\n');
    final root = strOf(ssh, 'root_login');
    // The same person coming in the same way is one row, with the latest time.
    final logins = <String, (Json, int)>{};
    for (final e in rowsOf(v.data['logins'])) {
      final key = [e['user'], e['address'], e['method'], e['fingerprint']].join(' ');
      final had = logins[key];
      // Newest first, so what stays is whether the first time was lately.
      final fresh = e['new_address'] == true && DateTime.now().difference(_at(e, 'at')!).inDays < 7;
      logins[key] = ({...had?.$1 ?? e, 'new_address': fresh}, (had?.$2 ?? 0) + 1);
    }
    return [
      StatTiles([
        (
          l.t('scPasswordLogin'),
          ssh['installed'] != true ? '—' : l.t(ssh['password'] == true ? 'scOn' : 'scOff'),
          ssh['installed'] != true ? null : (ssh['password'] == true ? BeacleColors.warn : BeacleColors.ok)
        ),
        (
          l.t('scRootLogin'),
          ssh['installed'] != true ? '—' : l.t('scRoot_$root'),
          ssh['installed'] != true ? null : (root == 'yes' && ssh['password'] == true ? BeacleColors.warn : BeacleColors.ok)
        ),
        (l.t('scFailedDay'), l.f('scFailedFrom', {'n': intOf(v.data, 'failed_total'), 'a': intOf(v.data, 'failed_addresses')}), null),
        (l.t('scBannedNow'), f2b['running'] == true ? '${rowsOf(f2b['bans']).length}' : l.t('scNoF2bShort'), null),
      ]),
      if (error.isNotEmpty)
        Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(error, style: TextStyle(fontSize: 12, color: BeacleColors.warn))),
      const SizedBox(height: 6),
      SectionHead(l.t('scSuccessful')),
      TableCard(
        flex: const [3, 4, 3, 5, 2, 3],
        columns: [
          l.t('sshHostUser'),
          l.t('tlAddress'),
          l.t('ntWho'),
          l.t('scSignedWith'),
          l.t('scTimes'),
          l.t('scLast')
        ],
        empty: l.t('scNoLogins'),
        rows: [
          for (final (e, times) in logins.values)
            if (v.matches([e['user'], e['address'], e['key_name']]))
              TableRowData([
                cell(strOf(e, 'user'), boldText),
                cell(strOf(e, 'address'), codeText),
                cell(whoIs(context, strOf(e, 'address')).$1, dimText),
                Row(children: [
                  Flexible(
                      child: cell(e['method'] == 'publickey'
                          ? l.f('scKeyNamed', {'name': strOf(e, 'key_name').isEmpty ? strOf(e, 'fingerprint') : strOf(e, 'key_name')})
                          : l.t('scMethodPassword'))),
                  if (e['new_address'] == true) ...[
                    const SizedBox(width: 8),
                    Tag(l.t('scNewAddress'), color: BeacleColors.warn),
                  ],
                ]),
                cell('$times'),
                Tooltip(message: '${_at(e, 'at') ?? ''}'.split('.').first, child: cell(_ago(l, e, 'at'), dimText)),
              ]),
        ],
      ),
      const SizedBox(height: 10),
      SectionHead(l.t('scFailed')),
      TableCard(
        flex: const [4, 3, 2, 6, 3],
        columns: [l.t('tlAddress'), l.t('ntWho'), l.t('scAttempts'), l.t('scTried'), l.t('scLast')],
        actions: 96,
        empty: l.t('scNoFailed'),
        rows: [
          for (final e in rowsOf(v.data['failed']))
            if (v.matches([e['address'], e['users']]))
              TableRowData([
                cell(strOf(e, 'address').isEmpty ? '?' : strOf(e, 'address'), codeText),
                cell(whoIs(context, strOf(e, 'address')).$1, dimText),
                cell('${e['attempts']}'),
                cell(
                    [
                      ((e['users'] as List?) ?? const []).join(', '),
                      if (intOf(e, 'more_users') > 0) l.f('scMoreNames', {'n': intOf(e, 'more_users')}),
                    ].join(' '),
                    dimText),
                cell(_ago(l, e, 'last'), dimText),
              ],
                  actions: e['banned'] == true
                      ? Tag(l.t('scBanned'), color: BeacleColors.err)
                      : strOf(e, 'address').isEmpty || whoIs(context, strOf(e, 'address')).$2
                          ? null
                          : SmallButton(l.t('scBan'), onPressed: () => _ban(context, v, strOf(e, 'address')))),
        ],
      ),
    ];
  }

  static String _span(L l, int seconds) => seconds < 0
      ? l.t('scForever')
      : seconds % 86400 == 0
          ? l.f('scDays', {'n': seconds ~/ 86400})
          : seconds % 3600 == 0
              ? l.f('tlHours', {'n': seconds ~/ 3600})
              : l.f('tlMin', {'n': (seconds / 60).ceil()});

  static List<Widget> _bans(BuildContext context, ServerView<Json> v) {
    final l = context.l;
    final f = v.data['fail2ban'] as Json;
    final jails = rowsOf(f['jails']);
    if (f['installed'] != true) {
      return [
        Text(l.t('scNoF2b'), style: cellText),
        const SizedBox(height: 10),
        const SizedBox(width: 520, child: CopyField('apt install fail2ban')),
      ];
    }
    Future<void> banDialog() async {
      final address = TextEditingController();
      var jail = _sshJail(v.data) ?? strOf(jails.first, 'name');
      final ok = await showFormDialog<bool>(
        context,
        title: l.t('scBanAddress'),
        submit: l.t('scBan'),
        cancel: l.t('cancel'),
        danger: true,
        valid: () => address.text.trim().isNotEmpty,
        fields: (_, set) => [
          formField(
              l.t('tlAddress'),
              TextField(
                  controller: address,
                  autofocus: true,
                  style: const TextStyle(fontSize: 13),
                  decoration: const InputDecoration(isDense: true, hintText: '203.0.113.7'),
                  onChanged: (_) => set(() {}))),
          formField(
              l.t('scJail'),
              pickField(jail, [for (final j in jails) (strOf(j, 'name'), strOf(j, 'name'))],
                  (x) => set(() => jail = x ?? jail))),
        ],
        onSubmit: () async {
          await _post(context, v, 'bans', {'jail': jail, 'address': address.text.trim()});
          return true;
        },
      );
      if (ok == true) await v.reload();
    }

    Future<void> editJail(Json j) async {
      final tries = TextEditingController(text: '${j['max_retry']}');
      final within = TextEditingController(text: '${(intOf(j, 'find_time') / 60).round()}');
      var forever = intOf(j, 'ban_time') < 0;
      final ban = TextEditingController(text: forever ? '60' : '${(intOf(j, 'ban_time') / 60).round()}');
      bool good(TextEditingController c) => (int.tryParse(c.text.trim()) ?? 0) > 0;
      final ok = await showFormDialog<bool>(
        context,
        title: l.f('scRuleOf', {'name': strOf(j, 'name')}),
        submit: l.t('save'),
        cancel: l.t('cancel'),
        valid: () => good(tries) && good(within) && (forever || good(ban)),
        fields: (_, set) {
          Widget number(String label, TextEditingController c) => formField(
              label,
              TextField(
                  controller: c,
                  keyboardType: TextInputType.number,
                  style: const TextStyle(fontSize: 13),
                  decoration: const InputDecoration(isDense: true),
                  onChanged: (_) => set(() {})));
          return [
            number(l.t('scMaxRetry'), tries),
            number(l.t('scFindTime'), within),
            formField(l.t('scBanFor'),
                chipSwitch([l.t('scBanTimed'), l.t('scForever')], forever ? 1 : 0, (i) => set(() => forever = i == 1))),
            if (!forever) number(l.t('scBanTime'), ban),
          ];
        },
        onSubmit: () async {
          await _post(context, v, 'jails', {
            'name': j['name'],
            'max_retry': int.parse(tries.text.trim()),
            'find_time': int.parse(within.text.trim()) * 60,
            'ban_time': forever ? -1 : int.parse(ban.text.trim()) * 60,
          });
          return true;
        },
      );
      if (ok == true) await v.reload();
    }

    final now = DateTime.now();
    return [
      Wrap(spacing: 6, runSpacing: 6, children: [
        Tag('Fail2Ban ${strOf(f, 'version')}'.trim()),
        Tag(l.t(f['running'] == true ? 'fwEnabled' : 'fwDisabled'),
            color: f['running'] == true ? BeacleColors.ok : BeacleColors.warn),
        Tag(l.t('scOwnSafe')),
      ]),
      if (strOf(f, 'error').isNotEmpty)
        Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(strOf(f, 'error'), style: TextStyle(fontSize: 12, color: BeacleColors.warn))),
      const SizedBox(height: 6),
      SectionHead(l.t('scJails')),
      TableCard(
        flex: const [3, 7, 2, 2],
        columns: [l.t('serverName'), l.t('ntRule'), l.t('scBanned'), l.t('scAllTime')],
        actions: 48,
        empty: l.t('scNoJails'),
        rows: [
          for (final j in jails)
            TableRowData([
              cell(strOf(j, 'name'), boldText),
              cell(l.f('scRuleText', {
                'n': intOf(j, 'max_retry'),
                'within': _span(l, intOf(j, 'find_time')),
                'ban': _span(l, intOf(j, 'ban_time')),
              })),
              cell('${intOf(j, 'banned')}'),
              cell('${intOf(j, 'total')}'),
            ], actions: rowIcon(Icons.tune, l.t('edit'), () => editJail(j))),
        ],
      ),
      const SizedBox(height: 10),
      SectionHead(l.t('scBannedList'), actions: [
        SmallButton(l.t('scBanAddress'),
            icon: Icons.block,
            color: BeacleColors.err,
            onPressed: jails.isEmpty || strOf(f, 'error').isNotEmpty ? null : banDialog),
      ]),
      TableCard(
        flex: const [4, 3, 3, 4],
        columns: [l.t('tlAddress'), l.t('ntWho'), l.t('scBannedBy'), l.t('scLeft')],
        actions: 110,
        empty: l.t('scNobodyBanned'),
        rows: [
          for (final b in rowsOf(f['bans']))
            if (v.matches([b['address'], b['jail']]))
              TableRowData([
                cell(strOf(b, 'address'), codeText),
                cell(whoIs(context, strOf(b, 'address')).$1, dimText),
                cell(strOf(b, 'jail')),
                cell(switch (_at(b, 'until')) {
                  null => l.t('scForever'),
                  final t => l.uptime(t.difference(now).inSeconds.clamp(0, 1 << 40)),
                }),
              ],
                  actions: SmallButton(l.t('scUnban'),
                      onPressed: () => v.change(context,
                          () => _post(context, v, 'bans/delete', {'jail': b['jail'], 'address': b['address']})))),
        ],
      ),
    ];
  }

  static List<Widget> _people(BuildContext context, ServerView<Json> v) {
    final l = context.l;
    final users = rowsOf(v.data['users']), keys = rowsOf(v.data['keys']);
    Widget keyField(TextEditingController c, StateSetter set) => TextField(
        controller: c,
        maxLines: 3,
        style: codeText,
        decoration: const InputDecoration(isDense: true, hintText: 'ssh-ed25519 AAAA…'),
        onChanged: (_) => set(() {}));

    Future<void> addKey([String? user]) async {
      final key = TextEditingController();
      var to = user ?? strOf(users.first, 'name');
      final ok = await showFormDialog<bool>(
        context,
        title: l.t('scAddKey'),
        submit: l.t('scAddKey'),
        cancel: l.t('cancel'),
        valid: () => key.text.trim().isNotEmpty,
        fields: (_, set) => [
          formField(
              l.t('sshHostUser'),
              pickField(to, [for (final u in users) (strOf(u, 'name'), strOf(u, 'name'))], (x) => set(() => to = x ?? to))),
          formField(l.t('scPublicKey'), keyField(key, set)),
          Text(l.t('scPublicKeyHint'), style: dimText),
        ],
        onSubmit: () async {
          await _post(context, v, 'keys', {'user': to, 'key': key.text.trim()});
          return true;
        },
      );
      if (ok == true) await v.reload();
    }

    Future<void> newUser() async {
      final name = TextEditingController(), key = TextEditingController();
      var sudo = false;
      final needsKey = (v.data['ssh'] as Json)['password'] != true;
      final made = await showFormDialog<Json>(
        context,
        title: l.t('dbNewUser'),
        submit: l.t('dbCreate'),
        cancel: l.t('cancel'),
        valid: () => name.text.trim().isNotEmpty && (!needsKey || key.text.trim().isNotEmpty),
        fields: (_, set) => [
          formField(
              l.t('serverName'),
              TextField(
                  controller: name,
                  autofocus: true,
                  style: const TextStyle(fontSize: 13),
                  decoration: const InputDecoration(isDense: true),
                  onChanged: (_) => set(() {}))),
          formField(l.t('scRights'),
              chipSwitch([l.t('scRights_user'), l.t('scRights_sudo')], sudo ? 1 : 0, (i) => set(() => sudo = i == 1))),
          formField(l.t(needsKey ? 'scPublicKey' : 'scPublicKeyOptional'), keyField(key, set)),
          Text(l.t(needsKey ? 'scKeyNeeded' : 'dbStrongPassword'), style: dimText),
        ],
        onSubmit: () async => await _post(
            context, v, 'users', {'name': name.text.trim(), 'sudo': sudo, 'key': key.text.trim()}) as Json,
      );
      if (made == null || !context.mounted) return;
      if (strOf(made, 'password').isNotEmpty) {
        await showSecretOnce(context,
            title: l.f('dbPasswordFor', {'name': strOf(made, 'user')}),
            lines: [(l.t(needsKey ? 'scSudoPassword' : 'sshHostPassword'), strOf(made, 'password'))]);
      }
      await v.reload();
    }

    Future<void> lock(Json u) async {
      final locked = u['locked'] == true;
      final ok = await showFormDialog<bool>(
        context,
        title: l.f(locked ? 'scUnlockUser' : 'scLockUser', {'name': strOf(u, 'name')}),
        submit: l.t(locked ? 'scUnlock' : 'scLock'),
        cancel: l.t('cancel'),
        danger: !locked,
        fields: (_, __) => [Text(l.t(locked ? 'scUnlockHint' : 'scLockHint'), style: cellText)],
        onSubmit: () async {
          await _post(context, v, 'users/lock', {'name': u['name'], 'locked': !locked});
          return true;
        },
      );
      if (ok == true) await v.reload();
    }

    Future<void> removeKey(Json k) async {
      final ok = await showFormDialog<bool>(
        context,
        title: l.f('scRemoveKey', {'name': strOf(k, 'name'), 'user': strOf(k, 'user')}),
        submit: l.t('delete'),
        cancel: l.t('cancel'),
        danger: true,
        fields: (_, __) => [
          Text(l.t('scRemoveKeyHint'), style: cellText),
          const SizedBox(height: 10),
          Text(strOf(k, 'fingerprint'), style: codeText),
        ],
        onSubmit: () async {
          await _post(context, v, 'keys/delete', {'user': k['user'], 'fingerprint': k['fingerprint']});
          return true;
        },
      );
      if (ok == true) await v.reload();
    }

    return [
      SectionHead(l.t('scUsers'), actions: [
        SmallButton(l.t('scTempLogin'), icon: Icons.timer_outlined, onPressed: () async {
          await showTempLoginDialog(context, v.vps);
          await v.reload();
        }),
        SmallButton(l.t('dbNewUser'), icon: Icons.add, onPressed: newUser),
      ]),
      TableCard(
        flex: const [3, 4, 2, 4],
        columns: [l.t('sshHostUser'), l.t('scRights'), l.t('scKeys'), l.t('scLastLogin')],
        actions: 84,
        rows: [
          for (final u in users)
            if (v.matches([u['name']]))
              TableRowData(
                [
                  cell(strOf(u, 'name'), boldText),
                  Row(children: [
                    Flexible(
                        child: Tooltip(
                            message: u['rights'] == 'docker' ? l.t('scDockerHint') : '',
                            child: Tag(l.t('scRights_${u['rights']}'),
                                color: u['rights'] == 'user' ? null : BeacleColors.warn))),
                    if (u['locked'] == true) ...[
                      const SizedBox(width: 6),
                      Tag(l.t('scLocked'), color: BeacleColors.err),
                    ],
                    if (u['temporary'] == true) ...[const SizedBox(width: 6), Tag(l.t('scTemporary'))],
                  ]),
                  cell('${intOf(u, 'keys')}'),
                  cell(u['last_login'] == null ? l.t('scNotLately') : _ago(l, u, 'last_login'), dimText),
                ],
                actions: Row(mainAxisSize: MainAxisSize.min, children: [
                  rowIcon(Icons.key_outlined, l.t('scAddKey'), () => addKey(strOf(u, 'name'))),
                  u['rights'] == 'root'
                      ? Tooltip(
                          message: l.t('scRootStays'),
                          child: Padding(
                              padding: const EdgeInsets.symmetric(horizontal: 12.5),
                              child: Icon(Icons.lock_outline, size: 16, color: BeacleColors.textDim)))
                      : u['locked'] == true
                          ? rowIcon(Icons.lock_open_outlined, l.t('scUnlock'), () => lock(u))
                          : rowIcon(Icons.block, l.t('scLock'), () => lock(u), danger: true),
                ]),
              ),
        ],
      ),
      const SizedBox(height: 10),
      SectionHead(l.t('scSshKeys'),
          actions: [SmallButton(l.t('scAddKey'), icon: Icons.add, onPressed: users.isEmpty ? null : () => addKey())]),
      TableCard(
        flex: const [4, 3, 2, 5, 4],
        columns: [l.t('serverName'), l.t('sshHostUser'), l.t('scType'), l.t('scFingerprint'), l.t('scLastUsed')],
        actions: 48,
        empty: l.t('scNoKeys'),
        rows: [
          for (final k in keys)
            if (v.matches([k['name'], k['user'], k['fingerprint']]))
              TableRowData([
                cell(strOf(k, 'name').isEmpty ? '—' : strOf(k, 'name'), boldText),
                cell(strOf(k, 'user')),
                cell(strOf(k, 'type'), dimText),
                cell(strOf(k, 'fingerprint'), codeText),
                cell(k['last_used'] == null ? l.t('scNotLately') : _ago(l, k, 'last_used'),
                    TextStyle(fontSize: 12, color: k['last_used'] == null ? BeacleColors.warn : BeacleColors.textDim)),
              ], actions: rowIcon(Icons.delete_outline, l.t('delete'), () => removeKey(k), danger: true)),
        ],
      ),
    ];
  }
}
