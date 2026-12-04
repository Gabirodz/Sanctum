import 'dart:io';

import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/data/models/chat_background.dart';
import 'package:native_tavern/presentation/providers/background_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/widgets/chat/chat_background_widget.dart';
import 'package:native_tavern/presentation/widgets/common/character_avatar_image.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  group('ChatBackground model', () {
    test('defaults use opaque bubbles and cover fit', () {
      const bg = ChatBackground();
      expect(bg.bubbleOpacity, 1.0);
      expect(bg.imageFit, BackgroundImageFit.cover);
      expect(bg.imageZoom, 1.0);
      expect(bg.imageAlignmentY, 0.0);

      final imgBg = ChatBackground.imagePath('/tmp/test.png');
      expect(imgBg.bubbleOpacity, 1.0);
      expect(imgBg.imageFit, BackgroundImageFit.cover);
      expect(imgBg.imageZoom, 1.0);
      expect(imgBg.imageAlignmentY, 0.0);
    });

    test('JSON round-trip and clamping preserve imageFit, zoom, and framing',
        () {
      final original = ChatBackground.imagePath(
        '/tmp/bg.png',
        opacity: 0.85,
        blur: true,
        blurAmount: 12.0,
        bubbleOpacity: 0.9,
        imageFit: BackgroundImageFit.zoom,
        imageZoom: 1.8,
        imageAlignmentY: -0.6,
      );

      final decoded = ChatBackground.fromJsonString(original.toJsonString());
      expect(decoded, equals(original));
      expect(decoded.hashCode, equals(original.hashCode));

      final clamped = ChatBackground.fromJson({
        'type': 'image',
        'imagePath': '/tmp/bg.png',
        'imageFit': 'unknown_fit',
        'imageZoom': 9.0,
        'imageAlignmentY': -5.0,
      });
      expect(clamped.imageFit, BackgroundImageFit.cover);
      expect(clamped.imageZoom, ChatBackground.maxImageZoom);
      expect(clamped.imageAlignmentY, ChatBackground.minImageAlignmentY);
      expect(clamped.bubbleOpacity, 1.0);
    });

    test('equality and hashCode account for blur, bubbleOpacity, and framing',
        () {
      final base = ChatBackground.imagePath('/tmp/bg.png');

      expect(base == base.copyWith(blur: true), isFalse);
      expect(base == base.copyWith(blurAmount: 15.0), isFalse);
      expect(base == base.copyWith(bubbleOpacity: 0.5), isFalse);
      expect(
        base == base.copyWith(imageFit: BackgroundImageFit.contain),
        isFalse,
      );
      expect(base == base.copyWith(imageZoom: 1.5), isFalse);
      expect(base == base.copyWith(imageAlignmentY: 0.4), isFalse);
    });
  });

  group('ChatBackgroundWidget fit rendering', () {
    late Directory tempDir;
    late String imagePath;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('chat-bg-fit-test-');
      final file = File('${tempDir.path}${Platform.pathSeparator}sample.png');
      // Minimal valid 1x1 transparent PNG.
      await file.writeAsBytes(const <int>[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, //
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, //
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, //
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, //
        0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, //
        0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, //
        0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, //
        0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, //
        0x42, 0x60, 0x82,
      ]);
      imagePath = file.path;
    });

    tearDown(() async {
      await tempDir.delete(recursive: true);
    });

    Future<void> pumpBackground(
      WidgetTester tester,
      ChatBackground background,
    ) async {
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            effectiveBackgroundProvider.overrideWith(
              (ref, characterId) async => background,
            ),
          ],
          child: const MaterialApp(
            home: Scaffold(
              body: ChatBackgroundWidget(
                characterId: 'char-1',
                child: Center(child: Text('Chat Body')),
              ),
            ),
          ),
        ),
      );
      await tester.pumpAndSettle();
    }

    testWidgets('renders contain with BoxFit.contain over letterbox fill',
        (tester) async {
      await pumpBackground(
        tester,
        ChatBackground.imagePath(
          imagePath,
          imageFit: BackgroundImageFit.contain,
        ),
      );

      final bgImage = tester.widget<CharacterBackgroundImage>(
        find.byType(CharacterBackgroundImage),
      );
      expect(bgImage.fit, BoxFit.contain);
      expect(bgImage.alignment, Alignment.center);

      final renderedImage = tester.widget<Image>(find.byType(Image));
      expect(renderedImage.fit, BoxFit.contain);
      expect(renderedImage.alignment, Alignment.center);
      expect(
        find.ancestor(
          of: find.byType(CharacterBackgroundImage),
          matching: find.byType(ColoredBox),
        ),
        findsWidgets,
      );
      expect(
        find.descendant(
          of: find.byType(ChatBackgroundWidget),
          matching: find.byType(Transform),
        ),
        findsNothing,
      );
    });

    testWidgets('renders cover with BoxFit.cover and vertical alignment',
        (tester) async {
      await pumpBackground(
        tester,
        ChatBackground.imagePath(
          imagePath,
          imageFit: BackgroundImageFit.cover,
          imageAlignmentY: -0.75,
        ),
      );

      final bgImage = tester.widget<CharacterBackgroundImage>(
        find.byType(CharacterBackgroundImage),
      );
      expect(bgImage.fit, BoxFit.cover);
      expect(bgImage.alignment, const Alignment(0, -0.75));

      final renderedImage = tester.widget<Image>(find.byType(Image));
      expect(renderedImage.fit, BoxFit.cover);
      expect(renderedImage.alignment, const Alignment(0, -0.75));
      expect(
        find.descendant(
          of: find.byType(ChatBackgroundWidget),
          matching: find.byType(Transform),
        ),
        findsNothing,
      );
    });

    testWidgets('renders fill with BoxFit.fill', (tester) async {
      await pumpBackground(
        tester,
        ChatBackground.imagePath(
          imagePath,
          imageFit: BackgroundImageFit.fill,
        ),
      );

      final bgImage = tester.widget<CharacterBackgroundImage>(
        find.byType(CharacterBackgroundImage),
      );
      expect(bgImage.fit, BoxFit.fill);

      final renderedImage = tester.widget<Image>(find.byType(Image));
      expect(renderedImage.fit, BoxFit.fill);
      expect(
        find.descendant(
          of: find.byType(ChatBackgroundWidget),
          matching: find.byType(Transform),
        ),
        findsNothing,
      );
    });

    testWidgets('renders zoom with ClipRect + Transform.scale and alignment',
        (tester) async {
      await pumpBackground(
        tester,
        ChatBackground.imagePath(
          imagePath,
          imageFit: BackgroundImageFit.zoom,
          imageZoom: 1.9,
          imageAlignmentY: 0.4,
        ),
      );

      final bgImage = tester.widget<CharacterBackgroundImage>(
        find.byType(CharacterBackgroundImage),
      );
      expect(bgImage.fit, BoxFit.cover);
      expect(bgImage.alignment, const Alignment(0, 0.4));

      final renderedImage = tester.widget<Image>(find.byType(Image));
      expect(renderedImage.fit, BoxFit.cover);
      expect(renderedImage.alignment, const Alignment(0, 0.4));

      final transformFinder = find.ancestor(
        of: find.byType(CharacterBackgroundImage),
        matching: find.byType(Transform),
      );
      expect(transformFinder, findsOneWidget);
      final transform = tester.widget<Transform>(transformFinder);
      expect(transform.transform.storage[0], closeTo(1.9, 0.001));
      expect(transform.transform.storage[5], closeTo(1.9, 0.001));
      expect(transform.alignment, const Alignment(0, 0.4));

      final clipFinder = find.ancestor(
        of: transformFinder,
        matching: find.byType(ClipRect),
      );
      expect(clipFinder, findsOneWidget);
    });

    test('effectiveBackgroundProvider applies global fit, zoom, and framing',
        () async {
      SharedPreferences.setMockInitialValues({});
      final prefs = await SharedPreferences.getInstance();
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final container = ProviderContainer(
        overrides: [
          sharedPreferencesProvider.overrideWithValue(prefs),
          databaseProvider.overrideWithValue(db),
        ],
      );
      addTearDown(container.dispose);

      await container
          .read(globalBackgroundProvider.notifier)
          .setBackground(ChatBackground.imagePath(imagePath));
      final settingsNotifier = container.read(appSettingsProvider.notifier);
      settingsNotifier.updateBackgroundImageFit(BackgroundImageFit.zoom);
      settingsNotifier.updateBackgroundImageZoom(2.1);
      settingsNotifier.updateBackgroundImageAlignmentY(-0.5);

      final effective =
          await container.read(effectiveBackgroundProvider(null).future);
      expect(effective.type, BackgroundType.image);
      expect(effective.imageFit, BackgroundImageFit.zoom);
      expect(effective.imageZoom, 2.1);
      expect(effective.imageAlignmentY, -0.5);
    });
  });
}
