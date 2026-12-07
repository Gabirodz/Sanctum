import 'dart:io';
import 'dart:ui';

import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_service.dart'
    show CallbackVaultController, InvalidVaultPassphraseException;
import 'package:native_tavern/presentation/widgets/common/export_passphrase_dialogs.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart' show AppDatabase;
import 'package:native_tavern/data/models/character.dart' as models;
import 'package:native_tavern/data/models/chat.dart';
import 'package:native_tavern/data/models/chat_background.dart';
import 'package:native_tavern/data/repositories/character_repository.dart';
import 'package:native_tavern/data/repositories/chat_repository.dart';
import 'package:native_tavern/domain/services/chat_export_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/tts_service.dart';
import 'package:native_tavern/l10n/generated/app_localizations.dart';
import 'package:native_tavern/presentation/providers/background_providers.dart';
import 'package:native_tavern/presentation/providers/chat_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/providers/tts_providers.dart';
import 'package:native_tavern/presentation/screens/chat/chat_screen.dart';
import 'package:native_tavern/presentation/widgets/common/adaptive_popup_menu.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'support/fake_system_tts_backend.dart';

/// Records encrypted export calls instead of running PBKDF2 and the share
/// sheet inside the widget test's fake-async zone.
class _RecordingChatExportService extends ChatExportService {
  String? encryptedPassphrase;
  int plaintextExports = 0;

  @override
  Future<void> exportAndShareEncrypted(
    Chat chat,
    List<ChatMessage> messages,
    models.Character character, {
    required String passphrase,
    String? userName,
    bool useJsonl = false,
    Rect? sharePositionOrigin,
    int iterations = 0,
  }) async {
    encryptedPassphrase = passphrase;
  }

  @override
  Future<void> exportAndShare(
    Chat chat,
    List<ChatMessage> messages,
    models.Character character, {
    String? userName,
    bool useJsonl = true,
    Rect? sharePositionOrigin,
  }) async {
    plaintextExports++;
  }
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('S29 chat export UI', () {
    late AppDatabase database;
    late Directory dataDirectory;
    late ProviderContainer container;
    late _RecordingChatExportService exportService;
    late String chatId;

    setUp(() async {
      SharedPreferences.setMockInitialValues({});
      final preferences = await SharedPreferences.getInstance();
      database = AppDatabase.forTesting(NativeDatabase.memory());
      dataDirectory = await Directory.systemTemp.createTemp('chat-export-ui-');
      final characterRepository =
          CharacterRepository(database, dataDirectory.path);
      exportService = _RecordingChatExportService();
      container = ProviderContainer(
        overrides: [
          databaseProvider.overrideWithValue(database),
          dataPathProvider.overrideWithValue(dataDirectory.path),
          characterRepositoryProvider.overrideWithValue(characterRepository),
          chatRepositoryProvider.overrideWithValue(ChatRepository(database)),
          sharedPreferencesProvider.overrideWithValue(preferences),
          llmServiceProvider.overrideWithValue(LLMService()),
          ttsServiceProvider.overrideWithValue(
            TTSService(systemTts: FakeSystemTTSBackend()),
          ),
          effectiveBackgroundProvider.overrideWith(
            (ref, characterId) async =>
                ChatBackground.imagePath('/unused-background.png'),
          ),
          ttsStopProvider.overrideWithValue(({String? ownerId}) async {}),
          chatExportServiceProvider.overrideWithValue(exportService),
        ],
      );
      final now = DateTime.utc(2026, 12, 6);
      await characterRepository.createCharacter(
        models.Character(
          id: 'export-character',
          name: 'Export Tester',
          createdAt: now,
          modifiedAt: now,
        ),
      );
      chatId = (await container
          .read(activeChatProvider.notifier)
          .createChat('export-character'))!;
    });

    tearDown(() async {
      container.dispose();
      await database.close();
      await dataDirectory.delete(recursive: true);
    });

    Future<void> openExportDialog(WidgetTester tester) async {
      tester.view.devicePixelRatio = 1;
      tester.view.physicalSize = const Size(1000, 1400);
      addTearDown(tester.view.resetDevicePixelRatio);
      addTearDown(tester.view.resetPhysicalSize);
      await tester.pumpWidget(UncontrolledProviderScope(
        container: container,
        child: MaterialApp(
          localizationsDelegates: AppLocalizations.localizationsDelegates,
          supportedLocales: AppLocalizations.supportedLocales,
          home: ChatScreen(chatId: chatId),
        ),
      ));
      for (var i = 0; i < 10; i++) {
        await tester.pump(const Duration(milliseconds: 50));
      }
      await tester.tap(find.byType(AdaptivePopupMenuButton<String>).last);
      await tester.pumpAndSettle();
      await tester.tap(find.text('Export Chat').last);
      await tester.pumpAndSettle();
    }

    testWidgets('shows the plaintext warning and exports encrypted',
        (tester) async {
      await openExportDialog(tester);

      expect(
        find.byKey(const Key('plaintext-chat-export-warning')),
        findsOneWidget,
      );
      expect(find.textContaining('not encrypted'), findsOneWidget);

      await tester.tap(find.byKey(const Key('encrypted-chat-export-button')));
      await tester.pumpAndSettle();

      final submit = find.byKey(const Key('export-passphrase-submit'));
      ElevatedButton submitButton() => tester.widget<ElevatedButton>(submit);

      // Too short: cannot submit.
      await tester.enterText(
        find.byKey(const Key('export-passphrase-field')),
        'short',
      );
      await tester.enterText(
        find.byKey(const Key('export-passphrase-confirm-field')),
        'short',
      );
      await tester.pump();
      expect(submitButton().onPressed, isNull);

      // Strong but mismatched: cannot submit.
      const passphrase = 'Correct-Horse-Battery-9';
      await tester.enterText(
        find.byKey(const Key('export-passphrase-field')),
        passphrase,
      );
      await tester.enterText(
        find.byKey(const Key('export-passphrase-confirm-field')),
        'Correct-Horse-Battery-8',
      );
      await tester.pump();
      expect(submitButton().onPressed, isNull);
      expect(find.text('Passphrases do not match.'), findsOneWidget);

      await tester.enterText(
        find.byKey(const Key('export-passphrase-confirm-field')),
        passphrase,
      );
      await tester.pump();
      expect(submitButton().onPressed, isNotNull);
      await tester.tap(submit);
      await tester.pumpAndSettle();

      expect(exportService.encryptedPassphrase, passphrase);
      expect(exportService.plaintextExports, 0);
      expect(tester.takeException(), isNull);
    });

    testWidgets('cancelling the passphrase dialog exports nothing',
        (tester) async {
      await openExportDialog(tester);
      await tester.tap(find.byKey(const Key('encrypted-chat-export-button')));
      await tester.pumpAndSettle();
      await tester.tap(find.text('Cancel').last);
      await tester.pumpAndSettle();

      expect(exportService.encryptedPassphrase, isNull);
      expect(exportService.plaintextExports, 0);
    });
  });

  group('S29 encrypted chat import routing', () {
    final now = DateTime.utc(2026, 12, 6);
    final chat = Chat(
      id: 'chat-import',
      characterId: 'char-import',
      title: 'Secret',
      createdAt: now,
      updatedAt: now,
    );
    final character = models.Character(
      id: 'char-import',
      name: 'Alice',
      createdAt: now,
      modifiedAt: now,
    );
    final messages = <ChatMessage>[
      ChatMessage(
        id: 'm1',
        chatId: 'chat-import',
        role: MessageRole.user,
        content: 'Top secret message',
        timestamp: now,
      ),
    ];
    const passphrase = 'Correct-Horse-Battery-9';

    test('.ntc.enc asks for the passphrase and decrypts', () async {
      final service = ChatExportService();
      final envelope = await service.exportToEncryptedJson(
        chat,
        messages,
        character,
        passphrase: passphrase,
        iterations: EncryptedBackupCrypto.minIterations,
      );
      expect(envelope, isNot(contains('Top secret message')));

      var asked = 0;
      final result = await service.importPickedContent(
        fileName: 'Alice_chat-import.NTC.ENC',
        content: envelope,
        requestPassphrase: () async {
          asked++;
          return passphrase;
        },
      );
      expect(asked, 1);
      expect(result, isNotNull);
      expect(result!.messages.single.content, 'Top secret message');
    });

    test('.ntc.enc is cancelled without a passphrase', () async {
      final service = ChatExportService();
      final envelope = await service.exportToEncryptedJson(
        chat,
        messages,
        character,
        passphrase: passphrase,
        iterations: EncryptedBackupCrypto.minIterations,
      );

      expect(
        await service.importPickedContent(
          fileName: 'chat.ntc.enc',
          content: envelope,
        ),
        isNull,
      );
      expect(
        await service.importPickedContent(
          fileName: 'chat.ntc.enc',
          content: envelope,
          requestPassphrase: () async => null,
        ),
        isNull,
      );
    });

    test('.ntc.enc with a wrong passphrase throws InvalidVaultPassphraseException', () async {
      final service = ChatExportService();
      final envelope = await service.exportToEncryptedJson(
        chat,
        messages,
        character,
        passphrase: passphrase,
        iterations: EncryptedBackupCrypto.minIterations,
      );

      await expectLater(
        service.importPickedContent(
          fileName: 'chat.ntc.enc',
          content: envelope,
          requestPassphrase: () async => 'Wrong-Horse-Battery-1',
        ),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
    });

    test('plaintext .jsonl import never asks for a passphrase', () async {
      final service = ChatExportService();
      final jsonl = await service.exportToJsonl(chat, messages, character);
      final result = await service.importPickedContent(
        fileName: 'chat.jsonl',
        content: jsonl,
        requestPassphrase: () async => fail('must not ask'),
      );
      expect(result, isNotNull);
      expect(result!.messages.single.content, 'Top secret message');
    });

    testWidgets(
      'R24: ExportPassphraseCreateDialog warns when passphrase matches vault and lets user change or proceed',
      (tester) async {
        const vaultPass = 'VaultReuseCheck!99';
        const otherPass = 'SeparateBackup!42';
        final vaultController = CallbackVaultController(
          onMatchesVaultPassphrase: (candidate) async => candidate == vaultPass,
        );
        String? dialogResult;

        await tester.pumpWidget(
          MaterialApp(
            localizationsDelegates: AppLocalizations.localizationsDelegates,
            supportedLocales: AppLocalizations.supportedLocales,
            home: Scaffold(
              body: Builder(
                builder: (context) => ElevatedButton(
                  onPressed: () async {
                    dialogResult = await showDialog<String>(
                      context: context,
                      barrierDismissible: false,
                      builder: (_) => ExportPassphraseCreateDialog(
                        title: 'Encrypt Export',
                        description: 'Pick a passphrase.',
                        confirmLabel: 'Export',
                        vaultController: vaultController,
                      ),
                    );
                  },
                  child: const Text('Open'),
                ),
              ),
            ),
          ),
        );

        await tester.tap(find.text('Open'));
        await tester.pumpAndSettle();

        // Enter the vault passphrase -> warning appears.
        await tester.enterText(
          find.byKey(const Key('export-passphrase-field')),
          vaultPass,
        );
        await tester.enterText(
          find.byKey(const Key('export-passphrase-confirm-field')),
          vaultPass,
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('export-passphrase-submit')));
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('backup-passphrase-vault-match-warning-dialog')),
          findsOneWidget,
        );

        // Choosing "Choose Different" keeps the passphrase dialog open.
        await tester.tap(find.byKey(const Key('backup-passphrase-reuse-change')));
        await tester.pumpAndSettle();
        expect(dialogResult, isNull);
        expect(find.byKey(const Key('export-passphrase-field')), findsOneWidget);

        // Re-submitting same passphrase and tapping "Continue Anyway" succeeds.
        await tester.tap(find.byKey(const Key('export-passphrase-submit')));
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('backup-passphrase-reuse-continue')));
        await tester.pumpAndSettle();
        expect(dialogResult, vaultPass);

        // Entering a distinct passphrase skips the warning completely.
        dialogResult = null;
        await tester.tap(find.text('Open'));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('export-passphrase-field')),
          otherPass,
        );
        await tester.enterText(
          find.byKey(const Key('export-passphrase-confirm-field')),
          otherPass,
        );
        await tester.pumpAndSettle();
        await tester.tap(find.byKey(const Key('export-passphrase-submit')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('backup-passphrase-vault-match-warning-dialog')),
          findsNothing,
        );
        expect(dialogResult, otherPass);
      },
    );
  });
}
