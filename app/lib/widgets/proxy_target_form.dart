import 'package:flutter/material.dart';
import '../l10n/strings.dart';
import '../models/models.dart';
import '../state/app_state.dart';
import '../theme.dart';
import 'common.dart';

/// Retain the source text around the field, including matchers, imports,
/// inline comments and whitespace. Ambiguous blocks stay in the code editor.
class CaddyField {
  final String source, directive, value;
  final int offset;
  CaddyField(this.source, this.directive, this.value, this.offset);

  static CaddyField? parse(ProxySite s) {
    if (s.provider != 'caddy' || s.managed || s.rawConfig.isEmpty) return null;
    final matches = RegExp(
            r'^[ \t]*(root|reverse_proxy)[ \t]+(?:\*[ \t]+)?([^ \t\r\n#]+)[ \t]*(?:#[^\n]*)?\r?$',
            multiLine: true)
        .allMatches(s.rawConfig)
        .toList();
    if (matches.length != 1) return null;
    final m = matches.single;
    final value = m[2]!;
    final field = CaddyField(s.rawConfig, m[1]!, value,
        m.start + m[0]!.indexOf(value, m[0]!.indexOf(m[1]!) + m[1]!.length));
    return field.valid(value) ? field : null;
  }

  bool valid(String text) => directive == 'root'
      ? RegExp(r'^/[a-zA-Z0-9_./-]*$').hasMatch(text)
      : RegExp(r'^[a-zA-Z0-9_.:/\[\]-]+$').hasMatch(text);

  String render(String text) =>
      source.replaceRange(offset, offset + value.length, text);
}

class ProxyTargetForm extends StatefulWidget {
  final ProxySite site;
  final AppState state;
  final Vps vps;
  final CaddyField? field;
  const ProxyTargetForm(
      {super.key,
      required this.site,
      required this.state,
      required this.vps,
      this.field});
  @override
  State<ProxyTargetForm> createState() => _ProxyTargetFormState();
}

class _ProxyTargetFormState extends State<ProxyTargetForm> {
  ProxySite get site => widget.site;
  late final initial = widget.field?.value ?? site.upstream;
  late final input = TextEditingController(text: initial);
  late final raw = TextEditingController(text: site.rawConfig);
  bool code = false, busy = false;
  String? error;
  @override
  void dispose() {
    input.dispose();
    raw.dispose();
    super.dispose();
  }

  Future<void> save() async {
    setState(() {
      busy = true;
      error = null;
    });
    try {
      widget.state.onUserAction();
      if (widget.field != null) {
        await widget.state.api.proxyUpdateSiteRaw(widget.vps.id, site.id,
            code ? raw.text : widget.field!.render(input.text.trim()));
      } else {
        await widget.state.api.proxyUpdateSite(
            widget.vps.id, site.id, {'upstream': input.text.trim()});
      }
      if (mounted) Navigator.pop(context, true);
    } catch (e) {
      if (mounted) {
        setState(() {
          busy = false;
          error = '$e';
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final field = widget.field;
    final value = input.text.trim();
    final valid = code
        ? raw.text.trim().isNotEmpty && raw.text != site.rawConfig
        : value != initial &&
            (field?.valid(value) ??
                (site.provider == 'traefik'
                    ? RegExp(r'^https?://[a-zA-Z0-9_.:/-]+$').hasMatch(value)
                    : RegExp(r'^(\[[a-fA-F0-9:]+\]|[\w.-]+):\d+$')
                        .hasMatch(value)));
    final label = field?.directive == 'root'
        ? 'root · ${context.l.t('pxStaticFiles')}'
        : switch (site.provider) {
            'traefik' => 'loadBalancer · URL',
            'haproxy' => 'server · host:port',
            'envoy' => 'socket_address · host:port',
            _ => context.l.t('psfForward')
          };
    return AlertDialog(
        title: Text(context.l.f('psfEditTitle', {'domain': site.domain}),
            style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
        content: SizedBox(
            width: 600,
            child: SingleChildScrollView(
                child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                  Text(site.sourceFile,
                      style: TextStyle(
                          color: BeacleColors.textDim,
                          fontFamily: 'Consolas',
                          fontSize: 12)),
                  const SizedBox(height: 20),
                  if (!code)
                    TextField(
                        controller: input,
                        enabled: !busy,
                        autofocus: true,
                        onChanged: (_) => setState(() {}),
                        decoration: InputDecoration(
                            labelText: label,
                            prefixIcon: Icon(
                                field?.directive == 'root'
                                    ? Icons.folder_outlined
                                    : Icons.dns_outlined,
                                size: 18))),
                  if (field != null) ...[
                    const SizedBox(height: 12),
                    Row(children: [
                      Text(context.l.t('psfSiteConfig'),
                          style: TextStyle(
                              fontSize: 11, color: BeacleColors.textDim)),
                      const Spacer(),
                      SmallButton(
                          context.l
                              .t(code ? 'psfBackToForm' : 'psfEditAsConfig'),
                          icon: code ? Icons.tune : Icons.code,
                          onPressed: busy ||
                                  (code && raw.text != field.render(value))
                              ? null
                              : () {
                                  setState(() {
                                    if (!code) raw.text = field.render(value);
                                    code = !code;
                                  });
                                })
                    ]),
                    const SizedBox(height: 8),
                    Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(14),
                        decoration: BoxDecoration(
                            color: BeacleColors.surfaceHi,
                            borderRadius: BorderRadius.circular(8)),
                        child: code
                            ? TextField(
                                controller: raw,
                                maxLines: null,
                                enabled: !busy,
                                onChanged: (_) => setState(() {}),
                                style: const TextStyle(
                                    fontFamily: 'Consolas', fontSize: 13))
                            : SelectableText(field.render(value),
                                style: const TextStyle(
                                    fontFamily: 'Consolas',
                                    fontSize: 13,
                                    height: 1.55))),
                  ] else ...[
                    const SizedBox(height: 12),
                    Text(context.l.t('pxApply${site.provider}'),
                        style: TextStyle(
                            color: BeacleColors.textDim, fontSize: 12)),
                  ],
                  if (error != null)
                    Text(error!, style: TextStyle(color: BeacleColors.err)),
                ]))),
        actions: [
          SmallButton(context.l.t('cancel'),
              onPressed: busy ? null : () => Navigator.pop(context, false)),
          SmallButton(context.l.t('save'),
              icon: Icons.check,
              color: valid ? BeacleColors.ok : null,
              onPressed: valid && !busy ? save : null),
        ]);
  }
}
