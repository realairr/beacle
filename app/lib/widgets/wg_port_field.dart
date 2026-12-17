import 'package:flutter/material.dart';

import '../l10n/strings.dart';

const defaultWgPort = 51931;

/// Zero omits wg_port so the backend uses its default. Null blocks submission.
int? parseWgPort(String text) {
  final value = text.trim();
  if (value.isEmpty) return 0;
  if (!RegExp(r'^[0-9]{1,5}$').hasMatch(value)) return null;
  final port = int.parse(value);
  return port >= 1 && port <= 65535 ? port : null;
}

int effectiveWgPort(String text) {
  final port = parseWgPort(text);
  return port == null || port == 0 ? defaultWgPort : port;
}

class WgPortField extends StatelessWidget {
  final String value;
  final bool enabled;
  final ValueChanged<String> onChanged;
  final VoidCallback? onSubmit;

  const WgPortField(
      {super.key,
      required this.value,
      required this.enabled,
      required this.onChanged,
      this.onSubmit});

  @override
  Widget build(BuildContext context) => TextFormField(
        initialValue: value,
        enabled: enabled,
        keyboardType: TextInputType.number,
        decoration: InputDecoration(
          labelText: context.l.t('wgPortLabel'),
          hintText: '$defaultWgPort',
          floatingLabelBehavior: FloatingLabelBehavior.always,
          isDense: true,
          errorText: parseWgPort(value) == null ? '1–65535' : null,
        ),
        onChanged: onChanged,
        onFieldSubmitted: onSubmit == null ? null : (_) => onSubmit!(),
      );
}
