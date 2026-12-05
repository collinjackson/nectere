import 'package:material_ui/material_ui.dart';

/// Selectable text that assistive technology can read. Flutter web exposes `SelectableText` as an
/// empty, disabled text box, so screen readers (and tests) would miss pairing codes, invite links
/// and messages; this reads the text out and keeps it selectable on screen.
class ReadableText extends StatelessWidget {
  const ReadableText(this.text, {super.key, this.style});
  final String text;
  final TextStyle? style;

  @override
  Widget build(BuildContext context) => Semantics(
        container: true,
        label: text,
        child: ExcludeSemantics(child: SelectableText(text, style: style)),
      );
}
