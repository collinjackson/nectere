// A small Markdown renderer for agent messages: headings, lists, quotes, fenced code, rules, and
// inline bold, italic, code and links. It draws text only (no HTML, images or link navigation),
// so nothing in a message can load or run anything. Screen readers get the plain text, as with
// ReadableText.
import 'package:material_ui/material_ui.dart';

/// One block of a message.
sealed class MdBlock {
  const MdBlock();
}

class MdHeading extends MdBlock {
  const MdHeading(this.level, this.text);
  final int level;
  final String text;
}

class MdParagraph extends MdBlock {
  const MdParagraph(this.text);
  final String text;
}

class MdListItem extends MdBlock {
  const MdListItem(this.marker, this.text, this.depth);
  final String marker; // '•' or '3.'
  final String text;
  final int depth;
}

class MdQuote extends MdBlock {
  const MdQuote(this.text);
  final String text;
}

class MdCode extends MdBlock {
  const MdCode(this.text);
  final String text;
}

class MdRule extends MdBlock {
  const MdRule();
}

final _heading = RegExp(r'^(#{1,6})\s+(.*?)\s*#*\s*$');
final _bullet = RegExp(r'^(\s*)[-*+]\s+(.*)$');
final _numbered = RegExp(r'^(\s*)(\d{1,9})[.)]\s+(.*)$');
final _fence = RegExp(r'^\s*(```|~~~)');
final _rule = RegExp(r'^\s*([-*_])(\s*\1){2,}\s*$');
final _quote = RegExp(r'^\s*>\s?(.*)$');

/// Splits a message into blocks.
List<MdBlock> parseBlocks(String source) {
  final lines = source.replaceAll('\r\n', '\n').split('\n');
  final blocks = <MdBlock>[];
  final para = <String>[];
  void flush() {
    if (para.isNotEmpty) blocks.add(MdParagraph(para.join('\n')));
    para.clear();
  }

  for (var i = 0; i < lines.length; i++) {
    final line = lines[i];
    final fence = _fence.firstMatch(line);
    if (fence != null) {
      flush();
      final code = <String>[];
      for (i++; i < lines.length && !lines[i].trimLeft().startsWith(fence.group(1)!); i++) {
        code.add(lines[i]);
      }
      blocks.add(MdCode(code.join('\n')));
      continue;
    }
    if (line.trim().isEmpty) {
      flush();
      continue;
    }
    final h = _heading.firstMatch(line);
    if (h != null) {
      flush();
      blocks.add(MdHeading(h.group(1)!.length, h.group(2)!));
      continue;
    }
    if (_rule.hasMatch(line)) {
      flush();
      blocks.add(const MdRule());
      continue;
    }
    final b = _bullet.firstMatch(line);
    if (b != null) {
      flush();
      blocks.add(MdListItem('•', b.group(2)!, b.group(1)!.length ~/ 2));
      continue;
    }
    final n = _numbered.firstMatch(line);
    if (n != null) {
      flush();
      blocks.add(MdListItem('${n.group(2)}.', n.group(3)!, n.group(1)!.length ~/ 2));
      continue;
    }
    final q = _quote.firstMatch(line);
    if (q != null) {
      flush();
      blocks.add(MdQuote(q.group(1)!));
      continue;
    }
    // A line under a list item that is indented continues it.
    if (para.isEmpty && blocks.isNotEmpty && blocks.last is MdListItem && line.startsWith('  ')) {
      final item = blocks.removeLast() as MdListItem;
      blocks.add(MdListItem(item.marker, '${item.text}\n${line.trim()}', item.depth));
      continue;
    }
    para.add(line);
  }
  flush();
  return blocks;
}

/// A run of inline text and its styling.
class MdSpan {
  const MdSpan(this.text, {this.bold = false, this.italic = false, this.code = false, this.link = false});
  final String text;
  final bool bold;
  final bool italic;
  final bool code;
  final bool link;
}

final _inline = RegExp(
  r'`([^`\n]+)`' // 1: code
  r'|\*\*(.+?)\*\*|__(.+?)__' // 2, 3: bold
  r'|\*(?!\s)(.+?)(?<!\s)\*|(?<![A-Za-z0-9])_(?!\s)(.+?)(?<!\s)_(?![A-Za-z0-9])' // 4, 5: italic
  r'|\[([^\]\n]+)\]\(([^)\s]+)\)', // 6, 7: link
);

/// Splits a block's text into styled runs. Bold and italic may contain each other and links.
List<MdSpan> parseInline(String text, {bool bold = false, bool italic = false}) {
  final out = <MdSpan>[];
  var at = 0;
  for (final m in _inline.allMatches(text)) {
    if (m.start > at) out.add(MdSpan(text.substring(at, m.start), bold: bold, italic: italic));
    if (m.group(1) != null) {
      out.add(MdSpan(m.group(1)!, bold: bold, italic: italic, code: true));
    } else if (m.group(2) != null || m.group(3) != null) {
      out.addAll(parseInline(m.group(2) ?? m.group(3)!, bold: true, italic: italic));
    } else if (m.group(4) != null || m.group(5) != null) {
      out.addAll(parseInline(m.group(4) ?? m.group(5)!, bold: bold, italic: true));
    } else {
      final label = m.group(6)!, url = m.group(7)!;
      out.add(MdSpan(label, bold: bold, italic: italic, link: true));
      if (label != url) out.add(MdSpan(' ($url)', bold: bold, italic: italic));
    }
    at = m.end;
  }
  if (at < text.length) out.add(MdSpan(text.substring(at), bold: bold, italic: italic));
  return out;
}

/// The plain text a screen reader hears: the message without its Markdown marks.
String plainText(String source) => parseBlocks(source).map((b) => switch (b) {
      MdHeading(:final text) || MdParagraph(:final text) || MdQuote(:final text) =>
        parseInline(text).map((s) => s.text).join(),
      MdListItem(:final marker, :final text) => '$marker ${parseInline(text).map((s) => s.text).join()}',
      MdCode(:final text) => text,
      MdRule() => '',
    }).where((s) => s.isNotEmpty).join('\n');

/// A message drawn from Markdown: selectable on screen, read out as plain text.
class MarkdownText extends StatelessWidget {
  const MarkdownText(this.source, {super.key});
  final String source;

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    final base = t.textTheme.bodyMedium ?? const TextStyle();
    final mono = base.copyWith(fontFamily: 'monospace', fontFamilyFallback: const ['Menlo', 'Consolas', 'Courier New']);
    TextSpan spans(String text, TextStyle style) => TextSpan(
          style: style,
          children: [
            for (final s in parseInline(text))
              TextSpan(
                text: s.text,
                style: TextStyle(
                  fontWeight: s.bold ? FontWeight.bold : null,
                  fontStyle: s.italic ? FontStyle.italic : null,
                  fontFamily: s.code ? mono.fontFamily : null,
                  fontFamilyFallback: s.code ? mono.fontFamilyFallback : null,
                  backgroundColor: s.code ? t.colorScheme.surfaceContainerLow : null,
                  decoration: s.link ? TextDecoration.underline : null,
                  color: s.link ? t.colorScheme.primary : null,
                ),
              ),
          ],
        );
    final children = <Widget>[];
    MdBlock? last;
    for (final b in parseBlocks(source)) {
      // Items of one list sit close together; other blocks get a paragraph's gap.
      if (last != null) children.add(SizedBox(height: last is MdListItem && b is MdListItem ? 4 : 8));
      last = b;
      children.add(switch (b) {
        MdHeading(:final level, :final text) => SelectableText.rich(spans(
            text,
            (level <= 2 ? t.textTheme.titleLarge : t.textTheme.titleMedium) ?? base,
          )),
        MdParagraph(:final text) => SelectableText.rich(spans(text, base)),
        MdListItem(:final marker, :final text, :final depth) => Padding(
            padding: EdgeInsets.only(left: 16.0 * depth),
            child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
              SizedBox(width: 28, child: Text(marker, style: base)),
              Expanded(child: SelectableText.rich(spans(text, base))),
            ]),
          ),
        MdQuote(:final text) => Container(
            padding: const EdgeInsets.only(left: 12),
            decoration: BoxDecoration(border: Border(left: BorderSide(color: t.colorScheme.outline, width: 3))),
            child: SelectableText.rich(spans(text, base.copyWith(color: t.colorScheme.onSurfaceVariant))),
          ),
        MdCode(:final text) => Container(
            width: double.infinity,
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(color: t.colorScheme.surfaceContainerLow, borderRadius: BorderRadius.circular(6)),
            child: SingleChildScrollView(scrollDirection: Axis.horizontal, child: SelectableText(text, style: mono)),
          ),
        MdRule() => const Divider(),
      });
    }
    return Semantics(
      container: true,
      label: plainText(source),
      child: ExcludeSemantics(
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, mainAxisSize: MainAxisSize.min, children: children),
      ),
    );
  }
}
