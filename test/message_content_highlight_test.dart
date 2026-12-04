import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/presentation/widgets/chat/message_content_widget.dart';

/// Recursively collect leaf [TextSpan]s from every [RichText] under [root].
List<TextSpan> _collectSpans(WidgetTester tester) {
  final spans = <TextSpan>[];

  void walk(InlineSpan span, TextStyle? inherited) {
    if (span is TextSpan) {
      final effectiveStyle =
          inherited == null ? span.style : inherited.merge(span.style);
      if (span.text != null && span.text!.isNotEmpty) {
        spans.add(TextSpan(text: span.text, style: effectiveStyle));
      }
      if (span.children != null) {
        for (final child in span.children!) {
          walk(child, effectiveStyle);
        }
      }
    }
  }

  for (final richText in tester.widgetList<RichText>(find.byType(RichText))) {
    walk(richText.text, null);
  }
  return spans;
}

TextSpan _findSpanContaining(List<TextSpan> spans, String substring) {
  return spans.firstWhere(
    (s) => (s.text ?? '').contains(substring),
    orElse: () => throw StateError(
      'No TextSpan containing "$substring" found in '
      '${spans.map((s) => '"${s.text}"').join(', ')}',
    ),
  );
}

void main() {
  testWidgets(
      'applies action color/italic, dialogue color (straight & curly), bold color, and fontSize',
      (tester) async {
    const baseColor = Color(0xFFE4E4E7);
    const actionColor = Color(0xFFA78BFA);
    const dialogueColor = Color(0xFFFBBF24);
    const boldColor = Color(0xFF67E8F9);

    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: MessageContentWidget(
            content: '*She waves warmly.* "Welcome back!" '
                '\u201CCurly speech works.\u201D **Stay vigilant.**',
            textColor: baseColor,
            fontSize: 20.0,
            actionTextColor: actionColor,
            italicizeActions: true,
            dialogueTextColor: dialogueColor,
            boldTextColor: boldColor,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final spans = _collectSpans(tester);

    final actionSpan = _findSpanContaining(spans, 'She waves warmly.');
    expect(actionSpan.style?.color, actionColor);
    expect(actionSpan.style?.fontStyle, FontStyle.italic);
    expect(actionSpan.style?.fontSize, 20.0);

    final straightDialogue = _findSpanContaining(spans, '"Welcome back!"');
    expect(straightDialogue.style?.color, dialogueColor);
    expect(straightDialogue.style?.fontSize, 20.0);

    final curlyDialogue =
        _findSpanContaining(spans, '\u201CCurly speech works.\u201D');
    expect(curlyDialogue.style?.color, dialogueColor);
    expect(curlyDialogue.style?.fontSize, 20.0);

    final boldSpan = _findSpanContaining(spans, 'Stay vigilant.');
    expect(boldSpan.style?.color, boldColor);
    expect(boldSpan.style?.fontWeight, FontWeight.bold);
    expect(boldSpan.style?.fontSize, 20.0);
  });

  testWidgets('honors italicizeActions=false for *actions*', (tester) async {
    const actionColor = Color(0xFF86EFAC);

    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: MessageContentWidget(
            content: '*Checks the compass* and nods.',
            textColor: Colors.white,
            fontSize: 16.0,
            actionTextColor: actionColor,
            italicizeActions: false,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final spans = _collectSpans(tester);
    final actionSpan = _findSpanContaining(spans, 'Checks the compass');
    expect(actionSpan.style?.color, actionColor);
    expect(actionSpan.style?.fontStyle, FontStyle.normal);
  });

  testWidgets('dialogue syntax does not swallow inline code or markdown links',
      (tester) async {
    const baseColor = Color(0xFFFFFFFF);
    const dialogueColor = Color(0xFFFBBF24);

    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: MessageContentWidget(
            content: 'Use `"not dialogue"` and [a link](https://example.com) '
                'then "real dialogue".',
            textColor: baseColor,
            fontSize: 16.0,
            dialogueTextColor: dialogueColor,
          ),
        ),
      ),
    );
    await tester.pumpAndSettle();

    final spans = _collectSpans(tester);

    final codeSpan = _findSpanContaining(spans, '"not dialogue"');
    expect(codeSpan.style?.fontFamily, 'monospace');
    expect(codeSpan.style?.color, isNot(dialogueColor));

    final linkSpan = _findSpanContaining(spans, 'a link');
    expect(linkSpan.style?.decoration, TextDecoration.underline);

    final dialogueSpan = _findSpanContaining(spans, '"real dialogue"');
    expect(dialogueSpan.style?.color, dialogueColor);
  });

  testWidgets(
      'invalidates cached subtree when fontSize or highlight props change',
      (tester) async {
    const content = '*Action* "Dialogue" **Bold**';

    Widget buildWith({
      required double fontSize,
      Color? actionColor,
      bool italicizeActions = true,
      Color? dialogueColor,
      Color? boldColor,
    }) {
      return MaterialApp(
        home: Scaffold(
          body: MessageContentWidget(
            content: content,
            textColor: Colors.white,
            fontSize: fontSize,
            actionTextColor: actionColor,
            italicizeActions: italicizeActions,
            dialogueTextColor: dialogueColor,
            boldTextColor: boldColor,
          ),
        ),
      );
    }

    await tester.pumpWidget(
      buildWith(
        fontSize: 15.0,
        actionColor: const Color(0xFF93C5FD),
        italicizeActions: true,
        dialogueColor: null,
        boldColor: const Color(0xFFFCA5A5),
      ),
    );
    await tester.pumpAndSettle();

    var spans = _collectSpans(tester);
    expect(_findSpanContaining(spans, 'Action').style?.fontSize, 15.0);
    expect(
      _findSpanContaining(spans, 'Action').style?.color,
      const Color(0xFF93C5FD),
    );
    expect(
      _findSpanContaining(spans, 'Action').style?.fontStyle,
      FontStyle.italic,
    );
    expect(_findSpanContaining(spans, '"Dialogue"').style?.color, Colors.white);
    expect(
      _findSpanContaining(spans, 'Bold').style?.color,
      const Color(0xFFFCA5A5),
    );

    // Rebuild with identical content but updated visual settings.
    await tester.pumpWidget(
      buildWith(
        fontSize: 22.0,
        actionColor: const Color(0xFF86EFAC),
        italicizeActions: false,
        dialogueColor: const Color(0xFFFBBF24),
        boldColor: const Color(0xFFF472B6),
      ),
    );
    await tester.pumpAndSettle();

    spans = _collectSpans(tester);
    expect(_findSpanContaining(spans, 'Action').style?.fontSize, 22.0);
    expect(
      _findSpanContaining(spans, 'Action').style?.color,
      const Color(0xFF86EFAC),
    );
    expect(
      _findSpanContaining(spans, 'Action').style?.fontStyle,
      FontStyle.normal,
    );
    expect(
      _findSpanContaining(spans, '"Dialogue"').style?.color,
      const Color(0xFFFBBF24),
    );
    expect(_findSpanContaining(spans, '"Dialogue"').style?.fontSize, 22.0);
    expect(
      _findSpanContaining(spans, 'Bold').style?.color,
      const Color(0xFFF472B6),
    );
  });
}
