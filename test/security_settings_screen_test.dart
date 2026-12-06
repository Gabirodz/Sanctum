import 'dart:async';

import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/android_security_channel.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:native_tavern/presentation/screens/settings/security_settings_screen.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';

Widget _wrapWithProviderScope({
  required VaultController controller,
  AndroidSecurityChannel securityChannel = AndroidSecurityChannel.instance,
  DatabaseBackupService? backupService,
  Future<String?> Function(String fileName, String encryptedEnvelope)?
      onSaveEncryptedBackup,
  Future<String?> Function()? onPickEncryptedBackup,
}) {
  return ProviderScope(
    overrides: <Override>[
      vaultControllerProvider.overrideWithValue(controller),
    ],
    child: MaterialApp(
      theme: AppTheme.darkTheme,
      home: SecuritySettingsScreen(
        securityChannel: securityChannel,
        backupService: backupService,
        onSaveEncryptedBackup: onSaveEncryptedBackup,
        onPickEncryptedBackup: onPickEncryptedBackup,
      ),
    ),
  );
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const methodChannel = MethodChannel(AndroidSecurityChannel.channelName);

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(methodChannel, null);
  });

  group('SecuritySettingsScreen', () {
    testWidgets(
      'displays SQLCipher version card, zero-recovery notice, and triggers Lock Vault Now',
      (WidgetTester tester) async {
        var lockCalls = 0;
        final controller = CallbackVaultController(
          initialState: const VaultSecurityState(
            cipherVersion: '4.6.1 community',
            isEncrypted: true,
            autoLockTimeout: VaultAutoLockTimeout.fiveMinutes,
            flagSecureEnabled: true,
          ),
          onLockVault: () async {
            lockCalls++;
          },
        );

        await tester.pumpWidget(_wrapWithProviderScope(controller: controller));

        expect(
          find.byKey(const Key('security-encryption-status-card')),
          findsOneWidget,
        );
        expect(find.text('SQLCipher 4.6.1 community'), findsOneWidget);
        expect(find.textContaining('Zero-recovery & device binding'), findsOneWidget);
        expect(
          find.textContaining('Encrypted in SQLCipher vault'),
          findsOneWidget,
        );
        expect(
          find.textContaining('Stored unencrypted in app sandbox'),
          findsOneWidget,
        );

        final lockNowTile = find.byKey(const Key('security-lock-now-tile'));
        await tester.scrollUntilVisible(
          lockNowTile,
          200,
          scrollable: find.byType(Scrollable),
        );
        await tester.pumpAndSettle();
        await tester.tap(lockNowTile);
        await tester.pumpAndSettle();

        expect(lockCalls, 1);
      },
    );

    testWidgets(
      'updates Auto-Lock Timeout selection via picker dialog',
      (WidgetTester tester) async {
        VaultAutoLockTimeout? selectedTimeout;
        final controller = CallbackVaultController(
          initialState: const VaultSecurityState(
            autoLockTimeout: VaultAutoLockTimeout.fiveMinutes,
          ),
          onSetAutoLockTimeout: (VaultAutoLockTimeout timeout) async {
            selectedTimeout = timeout;
          },
        );

        await tester.pumpWidget(_wrapWithProviderScope(controller: controller));

        final autoLockTile = find.byKey(const Key('security-auto-lock-tile'));
        await tester.scrollUntilVisible(
          autoLockTile,
          200,
          scrollable: find.byType(Scrollable),
        );
        await tester.pumpAndSettle();
        expect(find.text('5 minutes'), findsOneWidget);

        await tester.tap(autoLockTile);
        await tester.pumpAndSettle();

        expect(find.text('Immediate'), findsOneWidget);
        expect(find.text('1 minute'), findsOneWidget);
        expect(find.text('15 minutes'), findsOneWidget);
        expect(find.text('Never'), findsOneWidget);

        await tester.tap(find.byKey(const Key('auto-lock-option-1m')));
        await tester.pumpAndSettle();

        expect(selectedTimeout, VaultAutoLockTimeout.oneMinute);
        expect(find.text('1 minute'), findsOneWidget);
      },
    );

    testWidgets(
      'Change Passphrase dialog validates inputs, surfaces inline errors, and submits cleanly',
      (WidgetTester tester) async {
        String? submittedCurrent;
        String? submittedNew;
        Completer<void>? inFlight;
        var attempt = 0;

        final controller = CallbackVaultController(
          onChangePassphrase: ({
            required String currentPassphrase,
            required String newPassphrase,
          }) async {
            attempt++;
            if (attempt == 1) {
              throw const InvalidVaultPassphraseException(
                'Current vault passphrase is incorrect.',
              );
            }
            submittedCurrent = currentPassphrase;
            submittedNew = newPassphrase;
            inFlight = Completer<void>();
            return inFlight!.future;
          },
        );

        await tester.pumpWidget(_wrapWithProviderScope(controller: controller));

        final changePassphraseTile =
            find.byKey(const Key('security-change-passphrase-tile'));
        await tester.scrollUntilVisible(
          changePassphraseTile,
          200,
          scrollable: find.byType(Scrollable),
        );
        await tester.pumpAndSettle();
        await tester.tap(changePassphraseTile);
        await tester.pumpAndSettle();

        final currentField =
            find.byKey(const Key('change-passphrase-current-field'));
        final newField = find.byKey(const Key('change-passphrase-new-field'));
        final confirmField =
            find.byKey(const Key('change-passphrase-confirm-field'));
        final submitButton =
            find.byKey(const Key('change-passphrase-submit-button'));

        // Initially disabled.
        expect(tester.widget<FilledButton>(submitButton).onPressed, isNull);

        // Short new passphrase keeps submit disabled and shows Weak strength.
        await tester.enterText(currentField, 'Strong-Old-Vault-Pass-1!');
        await tester.enterText(newField, 'short');
        await tester.enterText(confirmField, 'short');
        await tester.pump();
        expect(find.text('Weak'), findsOneWidget);
        expect(tester.widget<FilledButton>(submitButton).onPressed, isNull);

        // Mismatched confirm shows inline error and keeps submit disabled.
        await tester.enterText(newField, 'Strong-Vault-Pass-123!');
        await tester.enterText(confirmField, 'Different-Strong-Pass-99!');
        await tester.pump();
        expect(find.text('Strong'), findsOneWidget);
        expect(find.text('Passphrases do not match.'), findsOneWidget);
        expect(tester.widget<FilledButton>(submitButton).onPressed, isNull);

        // Matching confirm enables submit; first attempt simulates wrong current passphrase.
        await tester.enterText(confirmField, 'Strong-Vault-Pass-123!');
        await tester.pump();
        expect(tester.widget<FilledButton>(submitButton).onPressed, isNotNull);

        await tester.tap(submitButton);
        await tester.pumpAndSettle();

        expect(
          find.byKey(const Key('change-passphrase-error-text')),
          findsOneWidget,
        );
        expect(
          find.text('Current vault passphrase is incorrect.'),
          findsOneWidget,
        );

        // Correcting current passphrase clears error and submits with spinner.
        await tester.enterText(currentField, 'Correct-Old-Pass-123!');
        await tester.pump();
        expect(
          find.byKey(const Key('change-passphrase-error-text')),
          findsNothing,
        );

        await tester.tap(submitButton);
        await tester.pump();

        expect(submittedCurrent, 'Correct-Old-Pass-123!');
        expect(submittedNew, 'Strong-Vault-Pass-123!');
        expect(find.byType(CircularProgressIndicator), findsOneWidget);

        inFlight!.complete();
        await tester.pumpAndSettle();

        expect(find.byType(AlertDialog), findsNothing);
        expect(find.text('Vault passphrase updated.'), findsOneWidget);
      },
    );

    testWidgets(
      'FLAG_SECURE switch invokes AndroidSecurityChannel and controller persistence',
      (WidgetTester tester) async {
        final channelCalls = <bool>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(methodChannel, (MethodCall call) async {
          if (call.method == AndroidSecurityChannel.setFlagSecureMethod) {
            final args = call.arguments as Map<Object?, Object?>;
            channelCalls.add(args['enabled'] as bool);
            return true;
          }
          return null;
        });

        final controllerCalls = <bool>[];
        final controller = CallbackVaultController(
          initialState: const VaultSecurityState(flagSecureEnabled: true),
          onSetFlagSecureEnabled: (bool enabled) async {
            controllerCalls.add(enabled);
          },
        );

        await tester.pumpWidget(_wrapWithProviderScope(controller: controller));

        final switchFinder =
            find.byKey(const Key('security-flag-secure-switch'));
        await tester.scrollUntilVisible(
          switchFinder,
          200,
          scrollable: find.byType(Scrollable),
        );
        await tester.pumpAndSettle();
        expect(tester.widget<SwitchListTile>(switchFinder).value, isTrue);

        await tester.tap(switchFinder);
        await tester.pumpAndSettle();

        expect(tester.widget<SwitchListTile>(switchFinder).value, isFalse);
        expect(channelCalls, <bool>[false]);
        expect(controllerCalls, <bool>[false]);

        await tester.tap(switchFinder);
        await tester.pumpAndSettle();

        expect(tester.widget<SwitchListTile>(switchFinder).value, isTrue);
        expect(channelCalls, <bool>[false, true]);
        expect(controllerCalls, <bool>[false, true]);
      },
    );

    testWidgets(
      'Wipe All Local Vault Data requires exact DELETE confirmation',
      (WidgetTester tester) async {
        var wipeCalls = 0;
        final controller = CallbackVaultController(
          onWipeVault: () async {
            wipeCalls++;
          },
        );

        await tester.pumpWidget(_wrapWithProviderScope(controller: controller));

        final wipeTile = find.byKey(const Key('security-wipe-vault-tile'));
        await tester.scrollUntilVisible(
          wipeTile,
          200,
          scrollable: find.byType(Scrollable),
        );
        await tester.pumpAndSettle();
        await tester.tap(wipeTile);
        await tester.pumpAndSettle();

        final confirmField =
            find.byKey(const Key('security-wipe-confirm-field'));
        final confirmButton =
            find.byKey(const Key('security-wipe-confirm-button'));

        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNull);

        await tester.enterText(confirmField, 'delete');
        await tester.pump();
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNull);

        await tester.enterText(confirmField, 'DEL');
        await tester.pump();
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNull);

        await tester.enterText(confirmField, 'DELETE');
        await tester.pump();
        expect(tester.widget<FilledButton>(confirmButton).onPressed, isNotNull);

        await tester.tap(confirmButton);
        await tester.pumpAndSettle();

        expect(wipeCalls, 1);
        expect(find.byType(AlertDialog), findsNothing);
      },
    );

    testWidgets(
      'Encrypted Backup & Restore section exports and imports .ntb.enc backups',
      (WidgetTester tester) async {
        final sourceDb = AppDatabase.forTesting(NativeDatabase.memory());
        final targetDb = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(sourceDb.close);
        addTearDown(targetDb.close);

        final now = DateTime.utc(2026, 12, 4);
        await sourceDb.into(sourceDb.tags).insert(
              TagsCompanion.insert(
                id: 'tag-encrypted-1',
                name: 'Encrypted Tag',
                createdAt: now,
              ),
            );

        String? exportedFileName;
        String? exportedEnvelope;
        final exportSaved = Completer<void>();
        final controller = CallbackVaultController();

        await tester.pumpWidget(
          _wrapWithProviderScope(
            controller: controller,
            backupService: DatabaseBackupService(
              sourceDb,
              defaultBackupIterations: EncryptedBackupCrypto.minIterations,
            ),
            onSaveEncryptedBackup: (String fileName, String envelope) async {
              exportedFileName = fileName;
              exportedEnvelope = envelope;
              if (!exportSaved.isCompleted) exportSaved.complete();
              return '/tmp/$fileName';
            },
          ),
        );

        final exportTile =
            find.byKey(const Key('security-export-encrypted-backup-tile'));
        await tester.scrollUntilVisible(
          exportTile,
          200,
          scrollable: find.byType(Scrollable),
        );
        await tester.pumpAndSettle();
        await tester.tap(exportTile);
        await tester.pumpAndSettle();

        final passField =
            find.byKey(const Key('encrypted-backup-passphrase-field'));
        final confirmField =
            find.byKey(const Key('encrypted-backup-confirm-field'));
        final submitBtn =
            find.byKey(const Key('encrypted-backup-export-submit-button'));

        // Weak/short passphrase is rejected.
        await tester.enterText(passField, 'short');
        await tester.enterText(confirmField, 'short');
        await tester.pump();
        expect(tester.widget<FilledButton>(submitBtn).onPressed, isNull);

        await tester.enterText(passField, 'Strong-Vault-Pass-123!');
        await tester.enterText(confirmField, 'Strong-Vault-Pass-123!');
        await tester.pump();
        expect(tester.widget<FilledButton>(submitBtn).onPressed, isNotNull);

        await tester.tap(submitBtn);
        await tester.pump();
        for (var i = 0; i < 120 && !exportSaved.isCompleted; i++) {
          await tester.runAsync(
            () => Future<void>.delayed(const Duration(milliseconds: 50)),
          );
          await tester.pump(const Duration(milliseconds: 50));
        }
        await tester.pumpAndSettle();

        expect(exportedFileName, endsWith('.ntb.enc'));
        expect(exportedEnvelope, isNotNull);
        expect(
          EncryptedBackupCrypto.isEncryptedBackupEnvelope(exportedEnvelope!),
          isTrue,
        );
        expect(exportedEnvelope, isNot(contains('Encrypted Tag')));

        // Import into targetDb via the SecuritySettingsScreen import flow.
        await tester.pumpWidget(
          _wrapWithProviderScope(
            controller: controller,
            backupService: DatabaseBackupService(targetDb),
            onPickEncryptedBackup: () async => exportedEnvelope,
          ),
        );

        final importTile =
            find.byKey(const Key('security-import-encrypted-backup-tile'));
        await tester.scrollUntilVisible(
          importTile,
          200,
          scrollable: find.byType(Scrollable),
        );
        await tester.pumpAndSettle();
        await tester.tap(importTile);
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('encrypted-backup-import-passphrase-field')),
          'Strong-Vault-Pass-123!',
        );
        await tester.pump();

        await tester.tap(
          find.byKey(const Key('encrypted-backup-import-submit-button')),
        );
        await tester.pump();
        var restoredTags = <Tag>[];
        for (var i = 0; i < 120 && restoredTags.isEmpty; i++) {
          await tester.runAsync(() async {
            await Future<void>.delayed(const Duration(milliseconds: 50));
            restoredTags = await targetDb.select(targetDb.tags).get();
          });
          await tester.pump(const Duration(milliseconds: 50));
        }
        await tester.pumpAndSettle();

        expect(restoredTags.map((t) => t.name), contains('Encrypted Tag'));
      },
    );
  });
}
