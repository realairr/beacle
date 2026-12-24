import 'package:flutter/material.dart';

import '../l10n/strings.dart';
import '../theme.dart';
import 'common.dart';

/// Pieces shared by the Databases, Network and Security screens.

TextStyle get dimText => TextStyle(fontSize: 12, color: BeacleColors.textDim);
TextStyle get cellText => TextStyle(fontSize: 12.5, color: BeacleColors.text);
TextStyle get boldText => TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: BeacleColors.text);
TextStyle get codeText => TextStyle(fontFamily: 'Consolas', fontSize: 12, color: BeacleColors.text);

/// One line that ends in "…" and shows itself whole in a tooltip.
Widget cell(String s, [TextStyle? style]) => Tooltip(
      message: s,
      waitDuration: const Duration(milliseconds: 600),
      child: Text(s, maxLines: 1, overflow: TextOverflow.ellipsis, style: style ?? cellText),
    );

class Tag extends StatelessWidget {
  final String text;
  final Color? color;
  const Tag(this.text, {super.key, this.color});

  @override
  Widget build(BuildContext context) => Container(
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
        decoration: BoxDecoration(
          color: color?.withValues(alpha: 0.14) ?? BeacleColors.surfaceHi,
          borderRadius: BorderRadius.circular(5),
        ),
        child: Text(text,
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(fontSize: 11, color: color ?? BeacleColors.text)),
      );
}

class SectionHead extends StatelessWidget {
  final String title;
  final List<Widget> actions;
  const SectionHead(this.title, {super.key, this.actions = const []});

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.fromLTRB(2, 6, 0, 8),
        child: SizedBox(
          height: 28,
          child: Row(children: [
            Expanded(child: Text(title, style: boldText)),
            for (final a in actions) ...[const SizedBox(width: 8), a],
          ]),
        ),
      );
}

Widget rowIcon(IconData i, String tip, VoidCallback? onPressed, {bool danger = false}) => IconButton(
      icon: Icon(i, size: 16, color: danger && onPressed != null ? BeacleColors.err : null),
      color: BeacleColors.text,
      tooltip: tip,
      visualDensity: VisualDensity.compact,
      onPressed: onPressed,
    );

/// A row of [TableCard]: its cells, buttons on the right, and what opens
/// below it. [onTap] makes the row clickable.
class TableRowData {
  final List<Widget> cells;
  final Widget? actions;
  final Widget? under;
  final VoidCallback? onTap;
  const TableRowData(this.cells, {this.actions, this.under, this.onTap});
}

/// A card with column heads and rows. [flex] sizes the columns, [actions] is
/// the width kept for the buttons.
class TableCard extends StatelessWidget {
  final List<int> flex;
  final List<String> columns;
  final List<TableRowData> rows;
  final double actions;
  final String empty;
  const TableCard(
      {super.key, required this.flex, required this.columns, required this.rows, this.actions = 0, this.empty = ''});

  Widget _line(List<Widget> cells, Widget? act) => Row(children: [
        for (var i = 0; i < flex.length; i++)
          Expanded(
            flex: flex[i],
            child: Padding(
              padding: const EdgeInsets.only(right: 12),
              child: Align(alignment: Alignment.centerLeft, child: cells[i]),
            ),
          ),
        if (actions > 0) SizedBox(width: actions, child: Align(alignment: Alignment.centerRight, child: act)),
      ]);

  @override
  Widget build(BuildContext context) => Container(
        clipBehavior: Clip.antiAlias,
        decoration: BoxDecoration(
          color: BeacleColors.card,
          borderRadius: BorderRadius.circular(BeacleRadius.card),
          border: Border.all(color: BeacleColors.cardBorder),
        ),
        child: Material(
          type: MaterialType.transparency,
          child: Column(children: [
            SizedBox(
              height: 34,
              child: Padding(
                padding: const EdgeInsets.fromLTRB(16, 0, 12, 0),
                child: _line([
                  for (final c in columns)
                    Text(c.toUpperCase(),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 10, letterSpacing: 0.6, color: BeacleColors.textDim))
                ], null),
              ),
            ),
            if (rows.isEmpty)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 16),
                child: Align(alignment: Alignment.centerLeft, child: Text(empty, style: dimText)),
              ),
            for (final r in rows) ...[
              Divider(height: 1, color: BeacleColors.cardBorder),
              InkWell(
                onTap: r.onTap,
                child: SizedBox(
                  height: 42,
                  child: Padding(padding: const EdgeInsets.fromLTRB(16, 0, 12, 0), child: _line(r.cells, r.actions)),
                ),
              ),
              if (r.under != null) r.under!,
            ],
          ]),
        ),
      );
}

/// Equal tiles with a label and a value.
class StatTiles extends StatelessWidget {
  final List<(String, String, Color?)> items;
  const StatTiles(this.items, {super.key});

  @override
  Widget build(BuildContext context) => Row(children: [
        for (final (i, (label, value, color)) in items.indexed) ...[
          if (i > 0) const SizedBox(width: 10),
          Expanded(
            child: Container(
              padding: const EdgeInsets.fromLTRB(14, 10, 14, 11),
              decoration: BoxDecoration(
                color: BeacleColors.card,
                borderRadius: BorderRadius.circular(BeacleRadius.card),
                border: Border.all(color: BeacleColors.cardBorder),
              ),
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(label.toUpperCase(),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 10, letterSpacing: 0.6, color: BeacleColors.textDim)),
                const SizedBox(height: 4),
                Text(value,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600, color: color ?? BeacleColors.text)),
              ]),
            ),
          ),
        ],
      ]);
}

/// A labelled control in a dialog.
Widget formField(String label, Widget child) => Padding(
      padding: const EdgeInsets.only(bottom: 12),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(label, style: dimText),
        const SizedBox(height: 6),
        child,
      ]),
    );

Widget chipSwitch(List<String> labels, int selected, ValueChanged<int> onTap) => Wrap(spacing: 6, runSpacing: 6, children: [
      for (final (i, t) in labels.indexed) TabChip(label: t, selected: i == selected, onTap: () => onTap(i)),
    ]);

Widget pickField<T>(T? value, List<(T, String)> items, ValueChanged<T?> onChanged) => DropdownButtonFormField<T>(
      initialValue: value,
      isExpanded: true,
      dropdownColor: BeacleColors.surfaceHi,
      style: TextStyle(fontSize: 13, color: BeacleColors.text),
      decoration: const InputDecoration(isDense: true),
      items: [
        for (final (v, label) in items)
          DropdownMenuItem(value: v, child: Text(label, maxLines: 1, overflow: TextOverflow.ellipsis))
      ],
      onChanged: onChanged,
    );

/// A dialog with a form: returns what [onSubmit] returns, or null when closed.
/// [onSubmit] may throw; the message is shown and the dialog stays open.
Future<T?> showFormDialog<T>(
  BuildContext context, {
  required String title,
  required String submit,
  required String cancel,
  required List<Widget> Function(BuildContext ctx, StateSetter set) fields,
  required Future<T> Function() onSubmit,
  bool Function()? valid,
  bool danger = false,
}) =>
    showDialog<T>(
      context: context,
      builder: (ctx) {
        var busy = false;
        String? error;
        return StatefulBuilder(builder: (ctx, set) {
          Future<void> go() async {
            set(() {
              busy = true;
              error = null;
            });
            try {
              final r = await onSubmit();
              if (ctx.mounted) Navigator.pop(ctx, r);
            } catch (e) {
              if (ctx.mounted) {
                set(() {
                  busy = false;
                  error = '$e';
                });
              }
            }
          }

          return AlertDialog(
            title: Text(title, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
            content: SizedBox(
              width: 480,
              child: SingleChildScrollView(
                child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
                  ...fields(ctx, set),
                  if (error != null)
                    Padding(
                      padding: const EdgeInsets.only(top: 6),
                      child: SelectableText(error!, style: TextStyle(fontSize: 12, color: BeacleColors.err)),
                    ),
                ]),
              ),
            ),
            actions: [
              TextButton(onPressed: () => Navigator.pop(ctx), child: Text(cancel)),
              SmallButton(submit,
                  color: danger ? BeacleColors.err : null, onPressed: busy || !(valid?.call() ?? true) ? null : go),
            ],
          );
        });
      },
    );

/// Something shown this one time, such as a new password.
Future<void> showSecretOnce(BuildContext context, {required String title, required List<(String, String)> lines}) =>
    showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: Text(title, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600)),
        content: SizedBox(
          width: 520,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(ctx.l.t('dbPasswordOnce'), style: TextStyle(fontSize: 12, color: BeacleColors.warn)),
            const SizedBox(height: 14),
            for (final (label, value) in lines) formField(label, CopyField(value)),
          ]),
        ),
        actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: Text(ctx.l.t('close')))],
      ),
    );
