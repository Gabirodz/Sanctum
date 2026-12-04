import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/data/models/chat_appearance_settings.dart';
import 'package:native_tavern/data/models/chat_background.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/screens/settings/chat_appearance_screen.dart';
import 'package:shared_preferences/shared_preferences.dart';

void main() {
  group('ChatAppearanceSettings', () {
    test('defaults have readable font size and solid opaque bubbles/panels', () {
      const settings = ChatAppearanceSettings();

      expect(settings.fontSize, 16.0);
      expect(settings.removeBubbleTransparency, isTrue);
      expect(settings.bubbleOpacity, 1.0);
      expect(settings.effectiveBubbleOpacity, 1.0);
      expect(settings.userBubbleColor, isNull);
      expect(settings.assistantBubbleColor, isNull);
      expect(settings.userTextColor, isNull);
      expect(settings.assistantTextColor, isNull);
      expect(settings.actionTextColor, isNull);
      expect(settings.italicizeActions, isTrue);
      expect(settings.dialogueTextColor, isNull);
      expect(settings.boldTextColor, isNull);
      expect(settings.useOpaqueVnPanel, isTrue);
      expect(settings.blockRemoteImages, isTrue);
    });

    test('JSON round-trip preserves all fields', () {
      const original = ChatAppearanceSettings(
        fontSize: 20.0,
        removeBubbleTransparency: false,
        bubbleOpacity: 0.65,
        userBubbleColor: '#3B82F6',
        assistantBubbleColor: '#1E293B',
        userTextColor: '#FFFFFF',
        assistantTextColor: '#E4E4E7',
        actionTextColor: '#A78BFA',
        italicizeActions: false,
        dialogueTextColor: '#FBBF24',
        boldTextColor: '#67E8F9',
        useOpaqueVnPanel: false,
        blockRemoteImages: false,
      );

      final roundTripped = ChatAppearanceSettings.fromJsonString(
        original.toJsonString(),
      );

      expect(roundTripped, equals(original));
      expect(roundTripped.hashCode, equals(original.hashCode));
      expect(roundTripped.blockRemoteImages, isFalse);

      // Legacy JSON missing blockRemoteImages defaults safely to true.
      final legacy = ChatAppearanceSettings.fromJson({'fontSize': 18.0});
      expect(legacy.blockRemoteImages, isTrue);
    });

    test('clamps fontSize and bubbleOpacity on copyWith and fromJson', () {
      final fromJsonLow = ChatAppearanceSettings.fromJson({
        'fontSize': 4.0,
        'bubbleOpacity': 0.01,
      });
      expect(fromJsonLow.fontSize, ChatAppearanceSettings.minFontSize);
      expect(
        fromJsonLow.bubbleOpacity,
        ChatAppearanceSettings.minBubbleOpacity,
      );

      final fromJsonHigh = ChatAppearanceSettings.fromJson({
        'fontSize': 99.0,
        'bubbleOpacity': 5.0,
      });
      expect(fromJsonHigh.fontSize, ChatAppearanceSettings.maxFontSize);
      expect(
        fromJsonHigh.bubbleOpacity,
        ChatAppearanceSettings.maxBubbleOpacity,
      );

      final copied = const ChatAppearanceSettings().copyWith(
        fontSize: 100.0,
        bubbleOpacity: -2.0,
      );
      expect(copied.fontSize, 28.0);
      expect(copied.bubbleOpacity, 0.2);

      expect(ChatAppearanceSettings.clampFontSize(double.nan), 16.0);
      expect(ChatAppearanceSettings.clampBubbleOpacity(double.infinity), 1.0);
    });

    test('removeBubbleTransparency overrides bubbleOpacity to 1.0', () {
      const solid = ChatAppearanceSettings(
        removeBubbleTransparency: true,
        bubbleOpacity: 0.35,
      );
      expect(solid.effectiveBubbleOpacity, 1.0);

      final translucent = solid.copyWith(removeBubbleTransparency: false);
      expect(translucent.effectiveBubbleOpacity, 0.35);
    });

    test('copyWith clear flags reset individual color overrides to null', () {
      const customized = ChatAppearanceSettings(
        userBubbleColor: '#112233',
        assistantBubbleColor: '#223344',
        userTextColor: '#334455',
        assistantTextColor: '#445566',
        actionTextColor: '#556677',
        dialogueTextColor: '#667788',
        boldTextColor: '#778899',
      );

      final cleared = customized.copyWith(
        clearUserBubbleColor: true,
        clearAssistantBubbleColor: true,
        clearUserTextColor: true,
        clearAssistantTextColor: true,
        clearActionTextColor: true,
        clearDialogueTextColor: true,
        clearBoldTextColor: true,
      );

      expect(cleared.userBubbleColor, isNull);
      expect(cleared.assistantBubbleColor, isNull);
      expect(cleared.userTextColor, isNull);
      expect(cleared.assistantTextColor, isNull);
      expect(cleared.actionTextColor, isNull);
      expect(cleared.dialogueTextColor, isNull);
      expect(cleared.boldTextColor, isNull);
    });

    test('hexToColor and colorToHex parse safely and reject malformed inputs',
        () {
      expect(
        ChatAppearanceSettings.hexToColor('#FBBF24'),
        const Color(0xFFFBBF24),
      );
      expect(
        ChatAppearanceSettings.hexToColor('fbbf24'),
        const Color(0xFFFBBF24),
      );
      expect(
        ChatAppearanceSettings.hexToColor('#abc'),
        const Color(0xFFAABBCC),
      );
      expect(
        ChatAppearanceSettings.hexToColor('#80112233'),
        const Color(0x80112233),
      );
      expect(ChatAppearanceSettings.hexToColor(''), isNull);
      expect(ChatAppearanceSettings.hexToColor('   '), isNull);
      expect(ChatAppearanceSettings.hexToColor('#ZZZZZZ'), isNull);
      expect(ChatAppearanceSettings.hexToColor('#12345'), isNull);
      expect(ChatAppearanceSettings.hexToColor(null), isNull);

      expect(
        ChatAppearanceSettings.colorToHex(const Color(0xFFFBBF24)),
        '#FBBF24',
      );
      expect(
        ChatAppearanceSettings.colorToHex(
          const Color(0x80112233),
          includeAlpha: true,
        ),
        '#80112233',
      );
    });

    test('AppSettings serializes background framing and chatAppearance cleanly',
        () {
      const settings = AppSettings(
        backgroundImageFit: BackgroundImageFit.zoom,
        backgroundImageZoom: 1.75,
        backgroundImageAlignmentY: -0.5,
        chatAppearance: ChatAppearanceSettings(
          fontSize: 19.0,
          actionTextColor: '#A78BFA',
          dialogueTextColor: '#FBBF24',
          boldTextColor: '#F472B6',
        ),
      );

      final decoded = AppSettings.fromJson(settings.toJson());
      expect(decoded.backgroundImageFit, BackgroundImageFit.zoom);
      expect(decoded.backgroundImageZoom, 1.75);
      expect(decoded.backgroundImageAlignmentY, -0.5);
      expect(decoded.chatAppearance, settings.chatAppearance);
    });
  });

  testWidgets('ChatAppearanceScreen updates settings live', (tester) async {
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

    await tester.pumpWidget(
      UncontrolledProviderScope(
        container: container,
        child: const MaterialApp(
          home: ChatAppearanceScreen(),
        ),
      ),
    );
    await tester.pumpAndSettle();

    expect(find.text('Chat Appearance'), findsOneWidget);
    expect(find.text('Live Preview'), findsOneWidget);

    // Quick font size chip updates provider state.
    await tester.tap(find.text('Large (19)'));
    await tester.pumpAndSettle();
    expect(container.read(appSettingsProvider).chatAppearance.fontSize, 19.0);

    // Turning off solid bubbles reveals the bubble opacity slider.
    final switchFinder =
        find.byKey(const Key('chat-appearance-remove-transparency-switch'));
    await tester.scrollUntilVisible(switchFinder, 200);
    await tester.tap(switchFinder);
    await tester.pumpAndSettle();

    expect(
      container
          .read(appSettingsProvider)
          .chatAppearance
          .removeBubbleTransparency,
      isFalse,
    );
    expect(
      find.byKey(const Key('chat-appearance-bubble-opacity-slider')),
      findsOneWidget,
    );

    // Block Remote Images defaults to true and can be toggled from Privacy & Media.
    expect(
      container.read(appSettingsProvider).chatAppearance.blockRemoteImages,
      isTrue,
    );
    final blockImagesSwitch =
        find.byKey(const Key('chat-appearance-block-remote-images-switch'));
    await tester.scrollUntilVisible(blockImagesSwitch, 250);
    await tester.tap(blockImagesSwitch);
    await tester.pumpAndSettle();

    expect(
      container.read(appSettingsProvider).chatAppearance.blockRemoteImages,
      isFalse,
    );
  });
}
