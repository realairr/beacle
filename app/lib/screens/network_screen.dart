import 'package:flutter/material.dart';

import '../api/api_client.dart';
import '../l10n/strings.dart';
import '../models/models.dart';
import '../theme.dart';
import '../widgets/common.dart';
import '../widgets/firewall_dialog.dart';
import '../widgets/metric_chart.dart';
import '../widgets/server_page.dart';
import '../widgets/tables.dart';

class _Net {
  final Json info;
  final List<Json> ports, connections;

  /// Null when the firewall could not be read.
  final FirewallStatus? fw;
  final MetricHistory? history;
  const _Net(this.info, this.ports, this.connections, this.fw, this.history);
}

/// Traffic, ports, connections, firewall and DNS of one server.
class NetworkScreen extends StatelessWidget {
  const NetworkScreen({super.key});

  static Future<_Net> _load(ApiClient api, Vps vps) async {
    final a = '/api/vps/${vps.id}/agent/network';
    Future<T?> orNull<T>(Future<T> f) => f.then<T?>((v) => v).catchError((_) => null);
    final fw = orNull(api.firewallStatus(vps.id)), hist = orNull(api.vpsHistory(vps.id));
    final r = await Future.wait([api.get(a), api.get('$a/ports'), api.get('$a/connections')]);
    return _Net(r[0] as Json, rowsOf(r[1]), rowsOf(r[2]), await fw, await hist);
  }

  @override
  Widget build(BuildContext context) {
    final l = context.l;
    return ServerPage<_Net>(hint: l.t('ntFilter'), load: _load, tabs: [
      ServerTab(l.t('ntTraffic'), _traffic),
      ServerTab(l.t('ntPorts'), _ports, count: (d) => d.ports.length),
      ServerTab(l.t('ntConnections'), _connections, count: (d) => d.connections.length),
      ServerTab(l.t('ntFirewall'), _firewall, count: (d) => (d.fw?.rules.length ?? 0) + (d.fw?.rules6.length ?? 0)),
      ServerTab(l.t('ntDns'), _dns),
    ]);
  }

  static String _kind(L l, String kind, String name) =>
      kind.isEmpty || kind == 'other' ? '' : l.t('ntKind_$kind');

  static List<Widget> _traffic(BuildContext context, ServerView<_Net> v) {
    final l = context.l;
    final samples = v.data.history?.samples ?? const <MetricSample>[];
    final last = samples.lastOrNull;
    // Each sample is the rate at that moment; held until the next one. A gap
    // longer than five minutes is time nobody measured.
    var down = 0.0, up = 0.0;
    for (var i = 1; i < samples.length; i++) {
      final s = samples[i].at.difference(samples[i - 1].at).inSeconds;
      if (s <= 0 || s > 300) continue;
      down += samples[i].rxPerS * s;
      up += samples[i].txPerS * s;
    }
    final open = v.data.ports.where((p) => p['reach'] == 'internet').length;
    final now = DateTime.now();
    return [
      StatTiles([
        (l.t('ntDownNow'), last == null ? '—' : '${fmtBytes(last.rxPerS)}/s', null),
        (l.t('ntUpNow'), last == null ? '—' : '${fmtBytes(last.txPerS)}/s', null),
        (l.t('ntDay'), '↓ ${fmtBytes(down)}   ↑ ${fmtBytes(up)}', null),
        (l.t('ntOpenPorts'), '$open', null),
      ]),
      const SizedBox(height: 14),
      if (samples.length > 1)
        MetricChart(
          title: l.t('ntLastDay'),
          samples: samples,
          from: now.subtract(const Duration(hours: 24)),
          to: now,
          panelDown: v.data.history?.panelDown ?? const [],
          series: [
            ChartSeries(
                label: l.t('ntDownload'),
                color: ChartColors.netIn,
                value: (s) => s.rxPerS.toDouble(),
                format: (x) => '${fmtBytes(x)}/s'),
            ChartSeries(
                label: l.t('ntUpload'),
                color: ChartColors.netOut,
                value: (s) => s.txPerS.toDouble(),
                format: (x) => '${fmtBytes(x)}/s'),
          ],
        ),
      const SizedBox(height: 10),
      SectionHead(l.t('ntInterfaces')),
      TableCard(
        flex: const [2, 3, 5, 4],
        columns: [l.t('serverName'), l.t('ntWhat'), l.t('tlAddress'), l.t('ntSinceBoot')],
        rows: [
          for (final i in rowsOf(v.data.info['interfaces']))
            if (v.matches([i['name'], i['addresses']]))
              TableRowData([
                cell(strOf(i, 'name'), boldText),
                cell(i['up'] == true ? _kind(l, strOf(i, 'kind'), strOf(i, 'name')) : l.t('ntDown'), dimText),
                cell(((i['addresses'] as List?) ?? const []).join(', '), codeText),
                cell('↓ ${fmtBytes(intOf(i, 'rx_bytes'))}   ↑ ${fmtBytes(intOf(i, 'tx_bytes'))}', dimText),
              ]),
        ],
      ),
    ];
  }

  static Future<void> _rule(BuildContext context, ServerView<_Net> v, String action,
      {String proto = 'tcp', String port = '', String source = '', bool ipv6 = false}) async {
    final done = await showFirewallRuleDialog(context,
        vpsId: v.vps.id, vpsName: v.vps.name, action: action, proto: proto, port: port, source: source, cloud: v.data.fw?.cloud ?? '',
        ipv6: ipv6);
    if (done) await v.reload();
  }

  static List<Widget> _ports(BuildContext context, ServerView<_Net> v) {
    final l = context.l;
    final editable = v.data.fw?.editable ?? false;
    Widget act(Json p) {
      if (p['protected'] == true) {
        return Tooltip(message: l.t('ntProtected'), child: Icon(Icons.lock_outline, size: 14, color: BeacleColors.textDim));
      }
      final why = strOf(p, 'why'), reach = strOf(p, 'reach');
      // Open over IPv6 alone: only an IPv6 rule closes it.
      final ipv6 = why == 'ipv6' && (v.data.fw?.hasIpv6 ?? false);
      // A rule changes nothing for ports Docker opens past the firewall, or
      // for ones that listen on a single address.
      if (!editable || why.startsWith('docker') || why == 'loopback' || why == 'address' || (why == 'ipv6' && !ipv6)) {
        return const SizedBox.shrink();
      }
      final allow = reach == 'nobody' || reach == 'some';
      return SmallButton(l.t(allow ? 'fwAllow' : 'ntBlock'),
          onPressed: () =>
              _rule(context, v, allow ? 'allow' : 'deny', proto: strOf(p, 'protocol'), port: '${p['port']}', ipv6: ipv6));
    }

    return [
      CloudNote(v.data.fw?.cloud ?? ''),
      SectionHead(l.t('fwOpenPorts')),
      TableCard(
        flex: const [2, 3, 4, 3, 5],
        columns: [l.t('ntPort'), l.t('ntProgram'), l.t('ntStartedBy'), l.t('ntReach'), l.t('dbWhy')],
        actions: 96,
        rows: [
          for (final p in v.data.ports)
            if (v.matches([p['port'], p['protocol'], p['process'], p['started_by'], p['addresses']]))
              TableRowData([
                cell('${p['port']}/${p['protocol']}', codeText),
                cell(strOf(p, 'process').isEmpty ? '—' : strOf(p, 'process'), boldText),
                cell(strOf(p, 'started_by').isEmpty ? '—' : strOf(p, 'started_by'), dimText),
                Tag(l.t('ntReach_${p['reach']}'),
                    color: switch (p['reach']) {
                      'internet' || 'unknown' => BeacleColors.warn,
                      'some' => BeacleColors.ok,
                      _ => null,
                    }),
                cell(
                    l.f('ntWhy_${p['why']}${p['why'] == 'rule' || p['why'] == 'default' ? '_${p['reach']}' : ''}',
                        {'fw': strOf(p, 'firewall'), 'detail': strOf(p, 'detail')}),
                    dimText),
              ], actions: act(p)),
        ],
      ),
      const SizedBox(height: 12),
      Text(l.t('ntPortsNote'), style: dimText),
    ];
  }

  static List<Widget> _connections(BuildContext context, ServerView<_Net> v) {
    final l = context.l;
    final editable = v.data.fw?.editable ?? false;
    List<TableRowData> rows(bool inbound) => [
          for (final c in v.data.connections)
            if ((c['inbound'] == true) == inbound &&
                v.matches([c['address'], c['process'], c['port'], whoIs(context, strOf(c, 'address')).$1]))
              () {
                final (who, mine) = whoIs(context, strOf(c, 'address'));
                return TableRowData(
                  [
                    cell(strOf(c, 'address'), codeText),
                    cell(c['ssh'] == true ? '$who, SSH' : who, dimText),
                    cell(strOf(c, 'process').isEmpty ? '—' : strOf(c, 'process'), boldText),
                    cell('${c['port']}', codeText),
                    cell('${c['count']}'),
                  ],
                  actions: inbound && editable && !mine && c['ssh'] != true && who == l.t('spInternet')
                      ? rowIcon(Icons.block, l.t('ntBlockAddress'),
                          () => _rule(context, v, 'deny', source: strOf(c, 'address')),
                          danger: true)
                      : null,
                );
              }()
        ];
    Widget table(bool inbound) => TableCard(
          flex: const [4, 3, 3, 2, 2],
          columns: [l.t('tlAddress'), l.t('ntWho'), l.t('ntProgram'), l.t('ntPort'), l.t('ntConnections')],
          actions: 48,
          empty: l.t('ntNoConnections'),
          rows: rows(inbound),
        );
    return [
      SectionHead(l.t('ntInbound')),
      table(true),
      const SizedBox(height: 10),
      SectionHead(l.t('ntOutbound')),
      table(false),
      const SizedBox(height: 12),
      Text(l.t('ntConnectionsNote'), style: dimText),
    ];
  }

  static List<Widget> _firewall(BuildContext context, ServerView<_Net> v) {
    final l = context.l;
    final f = v.data.fw;
    if (f == null) return [Text(l.t('fwLoadFailed'), style: dimText)];
    Future<void> delete(FirewallRule r) async {
      final done = await showFirewallDeleteDialog(context,
          vpsId: v.vps.id, vpsName: v.vps.name, rule: r, backend: f.backend);
      if (done) await v.reload();
    }

    return [
      Wrap(spacing: 6, runSpacing: 6, children: [
        Tag([f.backend, if (f.backendDetail.isNotEmpty) f.backendDetail].join(', ')),
        Tag(l.t(f.enabled ? 'fwEnabled' : 'fwDisabled'), color: f.enabled ? BeacleColors.ok : BeacleColors.warn),
        if (f.enabled && f.defaultIncoming.isNotEmpty)
          f.defaultIncoming == 'deny'
              ? Tag(l.t('ntRestBlocked'), color: BeacleColors.ok)
              : Tag(l.t('ntRestAllowed'), color: BeacleColors.warn),
        if (f.protectedPorts.isNotEmpty) Tag(l.f('ntGuarded', {'ports': f.protectedPorts.join(', ')})),
      ]),
      if (f.note.isNotEmpty)
        Padding(
            padding: const EdgeInsets.only(top: 8),
            child: Text(f.note, style: TextStyle(fontSize: 12, color: BeacleColors.warn))),
      CloudNote(f.cloud),
      ..._rules(context, v, f, f.rules, delete, title: f.hasIpv6 ? l.t('fwRulesV4') : l.t('fwRules')),
      if (f.hasIpv6) ...[
        const SizedBox(height: 10),
        ..._rules(context, v, f, f.rules6, delete, title: l.t('fwRulesV6'), ipv6: true),
      ],
    ];
  }

  static List<Widget> _rules(BuildContext context, ServerView<_Net> v, FirewallStatus f, List<FirewallRule> rules,
      Future<void> Function(FirewallRule) delete,
      {required String title, bool ipv6 = false}) {
    final l = context.l;
    final policy = ipv6 ? f.defaultIncoming6 : f.defaultIncoming;
    return [
      const SizedBox(height: 6),
      SectionHead(title, actions: [
        // Each family has a default of its own.
        if (ipv6 && policy.isNotEmpty)
          Tag(l.t(policy == 'deny' ? 'ntRestBlocked' : 'ntRestAllowed'),
              color: policy == 'deny' ? BeacleColors.ok : BeacleColors.warn),
        SmallButton(l.t('fwAllow'),
            icon: Icons.add, onPressed: f.editable ? () => _rule(context, v, 'allow', ipv6: ipv6) : null),
        SmallButton(l.t('ntBlockAddress'),
            icon: Icons.block,
            color: BeacleColors.err,
            onPressed: f.editable ? () => _rule(context, v, 'deny', ipv6: ipv6) : null),
      ]),
      TableCard(
        flex: const [2, 3, 4, 7],
        columns: [l.t('ntAction'), l.t('ntPort'), l.t('dbFrom'), l.t('ntRule')],
        actions: 72,
        empty: l.t('fwEmpty'),
        rows: [
          for (final r in rules)
            if (v.matches([r.raw, r.summary, r.comment]))
              TableRowData(
                [
                  switch (r.action) {
                    'allow' => Tag(l.t('ntAllows'), color: BeacleColors.ok),
                    'deny' => Tag(l.t('ntBlocks'), color: BeacleColors.err),
                    _ => Tag(l.t('ntOther')),
                  },
                  cell(r.port.isEmpty ? l.t('ntAnyPort') : '${r.port}${r.proto == 'any' ? '' : '/${r.proto}'}', codeText),
                  cell(r.source.isEmpty ? l.t('ntAnywhere') : r.source, r.source.isEmpty ? cellText : codeText),
                  cell(_ruleText(r), dimText),
                ],
                actions: Row(mainAxisSize: MainAxisSize.min, children: [
                  if (r.protected)
                    Tooltip(
                        message: l.t('ntProtected'),
                        child: Icon(Icons.lock_outline, size: 14, color: BeacleColors.textDim)),
                  if (r.id.isNotEmpty)
                    rowIcon(Icons.delete_outline, l.t('delete'), f.editable ? () => delete(r) : null, danger: true),
                ]),
              ),
        ],
      ),
    ];
  }

  /// The rule as the firewall writes it, without ufw's numbering and padding.
  static String _ruleText(FirewallRule r) {
    final raw = r.raw.replaceFirst(RegExp(r'^\[ *\d+\] *'), '').replaceAll(RegExp(r'\s+'), ' ');
    return [if (r.comment.isNotEmpty && !raw.contains(r.comment)) r.comment, if (raw.isNotEmpty) raw].join(' · ');
  }

  static List<Widget> _dns(BuildContext context, ServerView<_Net> v) {
    final l = context.l;
    return [
      SectionHead(l.t('ntDnsServers')),
      TableCard(
        flex: const [4, 3, 5],
        columns: [l.t('fsUploadServer'), l.t('ntAnswer'), l.t('ntSetBy')],
        empty: l.t('ntNoDns'),
        rows: [
          for (final d in rowsOf(v.data.info['dns']))
            if (v.matches([d['server'], d['source']]))
              TableRowData([
                cell(strOf(d, 'server'), codeText),
                (d['ms'] as num) < 0
                    ? Tag(l.t('ntNoAnswer'), color: BeacleColors.err)
                    : cell('${(d['ms'] as num).toStringAsFixed((d['ms'] as num) < 10 ? 1 : 0)} ms'),
                cell(strOf(d, 'source'), dimText),
              ]),
        ],
      ),
      const SizedBox(height: 10),
      SectionHead(l.t('ntRoutes')),
      TableCard(
        flex: const [4, 3, 5],
        columns: [l.t('ntTo'), l.t('ntVia'), l.t('ntInterface')],
        rows: [
          for (final r in rowsOf(v.data.info['routes']))
            if (v.matches([r['to'], r['via'], r['dev']]))
              TableRowData([
                cell(r['to'] == 'default' ? l.t('ntEverythingElse') : strOf(r, 'to'),
                    r['to'] == 'default' ? cellText : codeText),
                cell(strOf(r, 'via').isEmpty ? '—' : strOf(r, 'via'), codeText),
                cell(
                    [strOf(r, 'dev'), _kind(l, strOf(r, 'kind'), strOf(r, 'dev'))].where((s) => s.isNotEmpty).join(', '),
                    dimText),
              ]),
        ],
      ),
    ];
  }
}
