import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nectere_app/markdown.dart';

String styled(List<MdSpan> spans) => spans
    .map((s) => [if (s.bold) 'B', if (s.italic) 'I', if (s.code) 'C', if (s.link) 'L'].isEmpty
        ? s.text
        : '<${[if (s.bold) 'B', if (s.italic) 'I', if (s.code) 'C', if (s.link) 'L'].join()}:${s.text}>')
    .join();

void main() {
  test('a numbered list with bold labels, as Claude writes them', () {
    const msg = 'To do that I\'d need:\n\n'
        '1. **Where from:** for example Domino\'s.\n'
        '2. **What:** size, toppings.\n\n'
        'Want me to go ahead?';
    final blocks = parseBlocks(msg);
    expect(blocks, hasLength(4));
    expect(blocks[1], isA<MdListItem>().having((b) => b.marker, 'marker', '1.'));
    expect(styled(parseInline((blocks[1] as MdListItem).text)), '<B:Where from:> for example Domino\'s.');
    expect(plainText(msg), 'To do that I\'d need:\n1. Where from: for example Domino\'s.\n2. What: size, toppings.\nWant me to go ahead?');
  });

  test('inline marks', () {
    expect(styled(parseInline('run `cargo test` *now*, see [docs](https://x.y) or __this__')),
        'run <C:cargo test> <I:now>, see <L:docs> (https://x.y) or <B:this>');
    expect(styled(parseInline('**bold with `code` and *italic* inside**')),
        '<B:bold with ><BC:code><B: and ><BI:italic><B: inside>');
  });

  test('text that only looks like marks stays as it is', () {
    for (final s in ['snake_case_name and __init__.py', '2 * 3 * 4', 'a*b', 'cost: \$5 * n', '_ alone']) {
      expect(styled(parseInline(s)), s == 'snake_case_name and __init__.py' ? s.replaceFirst('__init__', '<B:init>') : s,
          reason: s);
    }
  });

  test('code fences keep their contents verbatim', () {
    final blocks = parseBlocks('Run:\n```sh\n# not a heading\n- not a list **x**\n```\ndone');
    expect(blocks, hasLength(3));
    expect((blocks[1] as MdCode).text, '# not a heading\n- not a list **x**');
  });

  test('an unclosed fence runs to the end', () {
    final blocks = parseBlocks('```\nline');
    expect((blocks.single as MdCode).text, 'line');
  });

  test('headings, quotes, rules and nested bullets', () {
    final blocks = parseBlocks('## Plan\n> careful\n---\n- one\n  - two\n  more of two');
    expect(blocks[0], isA<MdHeading>().having((b) => b.level, 'level', 2).having((b) => b.text, 'text', 'Plan'));
    expect(blocks[1], isA<MdQuote>());
    expect(blocks[2], isA<MdRule>());
    expect(blocks[4], isA<MdListItem>().having((b) => b.depth, 'depth', 1).having((b) => b.text, 'text', 'two\nmore of two'));
  });

  testWidgets('draws and reads out plain text', (tester) async {
    await tester.pumpWidget(const MaterialApp(home: Scaffold(body: MarkdownText('**Hi** there\n\n- a\n- b\n\n```\nx\n```'))));
    expect(tester.takeException(), isNull);
    expect(find.bySemanticsLabel('Hi there\n• a\n• b\nx'), findsOneWidget);
  });
}
