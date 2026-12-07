import 'dart:async';
import 'dart:io';

import 'package:drift/drift.dart' show DriftWrappedException, driftRuntimeOptions;
import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/android_security_channel.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/core/security/vault_device_pepper.dart';
import 'package:native_tavern/core/security/vault_metadata.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/presentation/screens/security/vault_gate_app.dart';
import 'package:native_tavern/presentation/screens/security/vault_lock_screen.dart';
import 'package:native_tavern/presentation/screens/settings/security_settings_screen.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:path/path.dart' as p;
import 'package:shared_preferences/shared_preferences.dart';

/// File-backed key-checked SQLCipher simulator that preserves keys across
/// atomic file renames (e.g. `vault.sqlite.partial` -> `vault.sqlite`).
class _RenameAwareFakeCipher {
  static const String _headerPrefix = 'sim-cipher:';
  final Map<String, String> _keyByPath = <String, String>{};
  final List<File> openedFiles = <File>[];
  final List<AppDatabase> createdDatabases = <AppDatabase>[];

  String? _readHeaderKey(File file) {
    if (!file.existsSync()) return null;
    try {
      final raw = file.readAsStringSync();
      if (raw.startsWith(_headerPrefix)) {
        return raw.substring(_headerPrefix.length);
      }
    } catch (_) {}
    return null;
  }

  AppDatabase open(File file, String rawKeyHex) {
    openedFiles.add(file);
    final path = file.path;
    if (!file.existsSync()) {
      file.parent.createSync(recursive: true);
      file.writeAsStringSync('$_headerPrefix$rawKeyHex');
      _keyByPath[path] = rawKeyHex;
    } else if (!_keyByPath.containsKey(path)) {
      final embedded = _readHeaderKey(file);
      if (embedded != null) {
        _keyByPath[path] = embedded;
      }
    }

    final expected = _keyByPath[path] ?? _readHeaderKey(file);
    if (expected != null && expected != rawKeyHex) {
      throw SqliteException(26, 'file is not a database');
    }
    _keyByPath[path] = rawKeyHex;
    final db = AppDatabase.forTesting(NativeDatabase.memory());
    createdDatabases.add(db);
    return db;
  }

  Future<void> rekey(File file, AppDatabase db, String newRawKeyHex) async {
    await db.rekeyEncryptedDatabase(newRawKeyHex);
    _keyByPath[file.path] = newRawKeyHex;
    if (file.existsSync()) {
      file.writeAsStringSync('$_headerPrefix$newRawKeyHex');
    }
  }
}

/// SharedPreferences wrapper that throws on `remove()` to simulate post-commit
/// cleanup failures (S10).
class _ThrowingRemovePrefs implements SharedPreferences {
  final SharedPreferences _inner;
  bool throwOnRemove = true;

  _ThrowingRemovePrefs(this._inner);

  @override
  Future<bool> remove(String key) async {
    if (throwOnRemove) {
      throw StateError('Simulated SharedPreferences remove failure for $key');
    }
    return _inner.remove(key);
  }

  @override
  bool containsKey(String key) => _inner.containsKey(key);

  @override
  Object? get(String key) => _inner.get(key);

  @override
  bool? getBool(String key) => _inner.getBool(key);

  @override
  double? getDouble(String key) => _inner.getDouble(key);

  @override
  int? getInt(String key) => _inner.getInt(key);

  @override
  Set<String> getKeys() => _inner.getKeys();

  @override
  String? getString(String key) => _inner.getString(key);

  @override
  List<String>? getStringList(String key) => _inner.getStringList(key);

  @override
  Future<bool> clear() => _inner.clear();

  @override
  // ignore: deprecated_member_use
  Future<bool> commit() => _inner.commit();

  @override
  Future<void> reload() => _inner.reload();

  @override
  Future<bool> setBool(String key, bool value) => _inner.setBool(key, value);

  @override
  Future<bool> setDouble(String key, double value) =>
      _inner.setDouble(key, value);

  @override
  Future<bool> setInt(String key, int value) => _inner.setInt(key, value);

  @override
  Future<bool> setString(String key, String value) =>
      _inner.setString(key, value);

  @override
  Future<bool> setStringList(String key, List<String> value) =>
      _inner.setStringList(key, value);
}

Future<void> _waitForFinder(
  WidgetTester tester,
  Finder finder, {
  int maxTicks = 80,
}) async {
  for (var i = 0; i < maxTicks; i++) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 50)),
    );
    await tester.pump();
    if (finder.evaluate().isNotEmpty) {
      return;
    }
  }
  throw TestFailure('Timed out waiting for $finder');
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  const testIterations = VaultMetadata.minIterations;

  group('S9: Partial-file vault migration and orphaned-vault retry', () {
    late Directory tempDir;
    late SharedPreferences prefs;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('vault_s9_test_');
      SharedPreferences.setMockInitialValues(<String, Object>{});
      prefs = await SharedPreferences.getInstance();
    });

    tearDown(() async {
      InitializationService.resetForTesting();
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    test(
      'migrates via vault.sqlite.partial, verifies before rename, and leaves no partial file',
      () async {
        final backingFile = File(p.join(tempDir.path, 'migrated_src.sqlite'));
        final seedDb = AppDatabase.forTesting(NativeDatabase(backingFile));
        await seedDb.into(seedDb.tags).insert(
              TagsCompanion.insert(
                id: 't1',
                name: 'Staged Tag',
                createdAt: DateTime.utc(2026, 12, 6),
              ),
            );
        await seedDb.close();

        File? migrationTarget;
        bool vaultExistedDuringMigration = true;
        bool vaultExistedDuringPartialOpen = true;
        final openSequence = <String>[];

        final service = VaultService(
          tempDir.path,
          prefs: prefs,
          kdfIterations: testIterations,
          plaintextDatabaseMigrator: ({
            required sourcePlaintextFile,
            required destinationVaultFile,
            required rawKeyHex,
          }) async {
            migrationTarget = destinationVaultFile;
            vaultExistedDuringMigration =
                File(p.join(tempDir.path, 'vault.sqlite')).existsSync();
            destinationVaultFile.parent.createSync(recursive: true);
            backingFile.copySync(destinationVaultFile.path);
            return const <String, int>{'tags': 1};
          },
          databaseOpener: (file, keyHex) {
            openSequence.add(p.basename(file.path));
            if (p.basename(file.path) == 'vault.sqlite.partial') {
              vaultExistedDuringPartialOpen =
                  File(p.join(tempDir.path, 'vault.sqlite')).existsSync();
            }
            return AppDatabase.forTesting(NativeDatabase(file));
          },
        );

        await service.legacyPlaintextDbFile.writeAsString('legacy-plaintext');

        final db = await service.createVault('PartialPass!1234');
        addTearDown(db.close);

        expect(migrationTarget?.path, service.partialVaultFile.path);
        expect(vaultExistedDuringMigration, isFalse);
        expect(vaultExistedDuringPartialOpen, isFalse);
        expect(openSequence, <String>['vault.sqlite.partial', 'vault.sqlite']);
        expect(service.partialVaultFile.existsSync(), isFalse);
        expect(service.vaultFile.existsSync(), isTrue);
        expect(service.vaultMetaFile.existsSync(), isTrue);
        expect(service.legacyPlaintextDbFile.existsSync(), isFalse);

        final tags = await db.select(db.tags).get();
        expect(tags.map((t) => t.name), <String>['Staged Tag']);
      },
    );

    test(
      'mid-migration crash leaving only vault.sqlite.partial does not enter orphaned state and cleans up cleanly',
      () async {
        final service = VaultService(
          tempDir.path,
          prefs: prefs,
          kdfIterations: testIterations,
        );
        await service.legacyPlaintextDbFile.writeAsString('intact-legacy-db');
        await service.partialVaultFile.writeAsString('half-written-partial');
        await File('${service.partialVaultFile.path}-wal')
            .writeAsString('partial-wal');

        expect(service.hasExistingVault(), isFalse);
        expect(service.hasOrphanedVaultFile(), isFalse);
        expect(service.hasLegacyPlaintextDatabase(), isTrue);
        expect(service.hasPartialVaultArtifacts(), isTrue);

        await service.cleanupPartialVaultArtifacts();
        expect(service.hasPartialVaultArtifacts(), isFalse);
        expect(service.partialVaultFile.existsSync(), isFalse);
        expect(service.legacyPlaintextDbFile.existsSync(), isTrue);
        expect(
          await service.legacyPlaintextDbFile.readAsString(),
          'intact-legacy-db',
        );
      },
    );

    test(
      'canRetryLegacyMigration and retryLegacyMigration protect intact legacy DB and orphan on failure, then recover cleanly',
      () async {
        final fakeCipher = _RenameAwareFakeCipher();
        var shouldFailMigration = true;

        final service = VaultService(
          tempDir.path,
          prefs: prefs,
          kdfIterations: testIterations,
          databaseOpener: fakeCipher.open,
          plaintextDatabaseMigrator: ({
            required sourcePlaintextFile,
            required destinationVaultFile,
            required rawKeyHex,
          }) async {
            await destinationVaultFile.writeAsString('partial-attempt');
            if (shouldFailMigration) {
              throw const VaultMigrationException('Simulated retry failure');
            }
            return const <String, int>{};
          },
        );

        // Orphan without legacy DB cannot retry.
        await service.vaultFile.writeAsString('old-orphan-bytes');
        expect(service.hasOrphanedVaultFile(), isTrue);
        expect(service.canRetryLegacyMigration(), isFalse);
        await expectLater(
          service.retryLegacyMigration('RetryPass!123456'),
          throwsA(isA<StateError>()),
        );

        // Empty (0-byte) legacy DB is refused without overwriting orphan.
        await service.legacyPlaintextDbFile.writeAsBytes(const <int>[]);
        expect(service.canRetryLegacyMigration(), isTrue);
        await expectLater(
          service.retryLegacyMigration('RetryPass!123456'),
          throwsA(isA<VaultMigrationException>()),
        );
        expect(await service.vaultFile.readAsString(), 'old-orphan-bytes');

        // Valid legacy DB, but migrator fails -> both legacy DB and orphan stay intact.
        await service.legacyPlaintextDbFile.writeAsString('real-legacy-data');
        await expectLater(
          service.retryLegacyMigration('RetryPass!123456'),
          throwsA(isA<VaultMigrationException>()),
        );
        expect(service.legacyPlaintextDbFile.existsSync(), isTrue);
        expect(service.vaultFile.existsSync(), isTrue);
        expect(await service.vaultFile.readAsString(), 'old-orphan-bytes');
        expect(service.partialVaultFile.existsSync(), isFalse);

        // Succeeding retry replaces orphan cleanly and commits vault.
        shouldFailMigration = false;
        final db = await service.retryLegacyMigration('RetryPass!123456');
        addTearDown(db.close);
        expect(service.hasExistingVault(), isTrue);
        expect(service.hasOrphanedVaultFile(), isFalse);
        expect(service.legacyPlaintextDbFile.existsSync(), isFalse);
        expect(service.partialVaultFile.existsSync(), isFalse);
      },
    );

    testWidgets(
      'VaultLockScreen standalone orphaned mode displays Retry Vault Setup only when canRetryLegacyMigration is true',
      (WidgetTester tester) async {
        var retryTapped = false;
        await tester.pumpWidget(
          MaterialApp(
            theme: AppTheme.darkTheme,
            home: VaultLockScreen(
              mode: VaultLockMode.orphanedRecovery,
              canRetryLegacyMigration: true,
              onRetryLegacyMigration: () {
                retryTapped = true;
              },
              onWipeVault: () async {},
            ),
          ),
        );
        await tester.pumpAndSettle();

        expect(find.text('Original Database Still Intact'), findsOneWidget);
        final retryButton = find.byKey(const Key('vault-retry-setup-button'));
        expect(retryButton, findsOneWidget);
        await tester.ensureVisible(retryButton);
        await tester.tap(retryButton);
        await tester.pump();
        expect(retryTapped, isTrue);
      },
    );

    testWidgets(
      'VaultGateApp orphaned mode offers Retry Vault Setup when legacy database.sqlite exists and migrates without wiping media',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1200, 1600);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        final fakeCipher = _RenameAwareFakeCipher();
        final vaultService = VaultService(
          tempDir.path,
          prefs: prefs,
          kdfIterations: testIterations,
          databaseOpener: fakeCipher.open,
          plaintextDatabaseMigrator: ({
            required sourcePlaintextFile,
            required destinationVaultFile,
            required rawKeyHex,
          }) async {
            return const <String, int>{};
          },
        );

        // Seed orphaned vault.sqlite, intact legacy database.sqlite, and user avatar media.
        vaultService.vaultFile.writeAsStringSync('orphaned-vault-bytes');
        vaultService.legacyPlaintextDbFile
            .writeAsStringSync('intact-legacy-db');
        final avatarFile = File(p.join(tempDir.path, 'avatars', 'hero.png'));
        avatarFile.parent.createSync(recursive: true);
        avatarFile.writeAsBytesSync(const <int>[1, 2, 3, 4]);

        await tester.pumpWidget(
          VaultGateApp(
            vaultService: vaultService,
            prefs: prefs,
            wipeCountdownDuration: Duration.zero,
            unlockedAppBuilder: (_) => const MaterialApp(
              home: Scaffold(body: Text('RETRY_MIGRATION_UNLOCKED')),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Clearly informs user that original database.sqlite is intact and offers Retry Vault Setup.
        expect(find.text('Original Database Still Intact'), findsOneWidget);
        expect(find.textContaining('database.sqlite'), findsWidgets);
        expect(
          find.byKey(const Key('vault-retry-setup-button')),
          findsOneWidget,
        );
        expect(find.byKey(const Key('vault-wipe-button')), findsOneWidget);

        // Tap Retry Vault Setup -> switches to create passphrase screen with Back button.
        await tester.tap(find.byKey(const Key('vault-retry-setup-button')));
        await tester.pumpAndSettle();
        expect(find.text('Create Encrypted Vault'), findsOneWidget);
        expect(
          find.byKey(const Key('vault-cancel-retry-button')),
          findsOneWidget,
        );

        // Test Back button returns to orphaned recovery cleanly.
        await tester.tap(find.byKey(const Key('vault-cancel-retry-button')));
        await tester.pumpAndSettle();
        expect(
          find.byKey(const Key('vault-retry-setup-button')),
          findsOneWidget,
        );

        // Enter Retry Vault Setup again and complete migration.
        await tester.tap(find.byKey(const Key('vault-retry-setup-button')));
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('vault-passphrase-field')),
          'Recovered-Pass-99!',
        );
        await tester.enterText(
          find.byKey(const Key('vault-confirm-field')),
          'Recovered-Pass-99!',
        );
        await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
        await tester.pump();
        await tester.tap(find.byKey(const Key('vault-submit-button')));
        await tester.pump();

        await _waitForFinder(tester, find.text('RETRY_MIGRATION_UNLOCKED'));
        await tester.pumpAndSettle();

        expect(find.text('RETRY_MIGRATION_UNLOCKED'), findsOneWidget);
        expect(vaultService.hasExistingVault(), isTrue);
        expect(vaultService.legacyPlaintextDbFile.existsSync(), isFalse);
        // Media files MUST NOT have been wiped!
        expect(avatarFile.existsSync(), isTrue);
      },
    );
  });

  group('S10: Post-commit cleanup never rolls back a committed vault', () {
    late Directory tempDir;
    late SharedPreferences basePrefs;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('vault_s10_test_');
      SharedPreferences.setMockInitialValues(<String, Object>{
        'llm_config': '{"apiKey":"sk-test"}',
      });
      basePrefs = await SharedPreferences.getInstance();
    });

    tearDown(() async {
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    test(
      'createVault keeps vault.sqlite, vault_meta.json, and device pepper intact if purgePlaintextPrefs throws post-commit',
      () async {
        final throwingPrefs = _ThrowingRemovePrefs(basePrefs);
        final fakeCipher = _RenameAwareFakeCipher();
        final pepperStore = MemoryVaultDevicePepperStore();

        final service = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          devicePepperStore: pepperStore,
          requireDevicePepper: true,
          prefs: throwingPrefs,
          kdfIterations: testIterations,
          plaintextDatabaseMigrator: ({
            required sourcePlaintextFile,
            required destinationVaultFile,
            required rawKeyHex,
          }) async {
            return const <String, int>{};
          },
        );
        await service.legacyPlaintextDbFile.writeAsString('legacy-plaintext');

        final db = await service.createVault('PostCommit!Safe123');
        addTearDown(db.close);

        // Committed vault, metadata, and pepper MUST survive post-commit prefs error!
        expect(service.hasExistingVault(), isTrue);
        expect(service.vaultFile.existsSync(), isTrue);
        expect(service.vaultMetaFile.existsSync(), isTrue);
        expect(pepperStore.hasPepper, isTrue);

        // Returned DB handle must still be open and usable.
        final rows = await db.select(db.globalStates).get();
        expect(rows.map((r) => r.key), contains('llm_config'));

        // Subsequent unlock succeeds with the same passphrase.
        throwingPrefs.throwOnRemove = false;
        final unlocked = await service.unlockVault('PostCommit!Safe123');
        await unlocked.close();
      },
    );
  });

  group('S17: Vault robustness part 1 (V-3, V-5, V-12)', () {
    late Directory tempDir;
    late SharedPreferences prefs;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('vault_s17_test_');
      SharedPreferences.setMockInitialValues(<String, Object>{});
      prefs = await SharedPreferences.getInstance();
    });

    tearDown(() async {
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    test(
      'V-3: eagerly migrates all non-LLM and LLM settings prefs into global_states before purging plaintext prefs',
      () async {
        const expectedEntries = <String, String>{
          'tts_settings': '{"provider":"openai","apiKey":"tts-secret-key"}',
          'stt_settings': '{"provider":"openai","apiKey":"stt-secret-key"}',
          'image_gen_settings': '{"provider":"dalle","apiKey":"img-secret-key"}',
          'translation_settings': '{"provider":"deepl","apiKey":"tr-secret-key"}',
          'vector_storage_settings': '{"provider":"openai","apiKey":"vec-secret"}',
          'llm_config': '{"provider":"venice","apiKey":"llm-secret"}',
          'llm_provider_config_venice': '{"apiKey":"venice-secret"}',
          'llm_provider_config_openai': '{"apiKey":"openai-secret"}',
          'connection_profiles': '[{"id":"p1","name":"My Profile"}]',
          'ai_custom_presets': '[{"id":"preset1","name":"Custom"}]',
          'app_settings': '{"darkMode":true}',
          'global_chat_background': '{"type":"image","path":"/bg.png"}',
          'custom_themes': '[{"id":"th1","name":"Midnight"}]',
          'character_background_char1': '{"type":"image","path":"/c1.png"}',
          'character_voice_char1': '{"voiceId":"alloy"}',
        };
        for (final entry in expectedEntries.entries) {
          await prefs.setString(entry.key, entry.value);
        }

        final fakeCipher = _RenameAwareFakeCipher();
        final service = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );

        final db = await service.createVault('MigratePrefs!1234');
        addTearDown(db.close);

        // Every single key must now exist in SQLCipher global_states with exact JSON.
        final rows = await db.select(db.globalStates).get();
        final byKey = <String, String>{
          for (final row in rows) row.key: row.value,
        };
        for (final entry in expectedEntries.entries) {
          expect(
            byKey[entry.key],
            entry.value,
            reason: 'Expected ${entry.key} to be migrated into global_states',
          );
          expect(
            prefs.containsKey(entry.key),
            isFalse,
            reason: 'Expected ${entry.key} to be purged from SharedPreferences',
          );
        }
      },
    );

    test(
      'V-3: eager prefs migration does not overwrite rows already present in migrated database',
      () async {
        final backingFile = File(p.join(tempDir.path, 'preexisting_gs.sqlite'));
        final seedDb = AppDatabase.forTesting(NativeDatabase(backingFile));
        await seedDb.into(seedDb.globalStates).insert(
              GlobalStatesCompanion.insert(
                key: 'tts_settings',
                value: '{"apiKey":"authoritative-db-key"}',
                updatedAt: DateTime.utc(2026, 12, 6),
              ),
            );
        await seedDb.close();

        await prefs.setString('tts_settings', '{"apiKey":"stale-prefs-key"}');
        await prefs.setString('stt_settings', '{"apiKey":"only-in-prefs-key"}');

        final service = VaultService(
          tempDir.path,
          prefs: prefs,
          kdfIterations: testIterations,
          plaintextDatabaseMigrator: ({
            required sourcePlaintextFile,
            required destinationVaultFile,
            required rawKeyHex,
          }) async {
            destinationVaultFile.parent.createSync(recursive: true);
            backingFile.copySync(destinationVaultFile.path);
            return const <String, int>{'global_states': 1};
          },
          databaseOpener: (file, keyHex) =>
              AppDatabase.forTesting(NativeDatabase(file)),
        );
        await service.legacyPlaintextDbFile.writeAsString('legacy-src');

        final db = await service.createVault('NoOverwrite!1234');
        addTearDown(db.close);

        final rows = await db.select(db.globalStates).get();
        final byKey = <String, String>{
          for (final row in rows) row.key: row.value,
        };
        expect(byKey['tts_settings'], '{"apiKey":"authoritative-db-key"}');
        expect(byKey['stt_settings'], '{"apiKey":"only-in-prefs-key"}');
        expect(prefs.containsKey('tts_settings'), isFalse);
        expect(prefs.containsKey('stt_settings'), isFalse);
      },
    );

    test(
      'V-5: failed post-unlock KDF/pepper upgrade does not throw, lock out, or leak open DB handle',
      () async {
        final fakeCipher = _RenameAwareFakeCipher();
        final baseService = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );
        final created = await baseService.createVault('UpgradeFailPass!1');
        await created.close();

        // Attempt unlock with higher iterations + device pepper, but simulate rekey failure.
        final pepperStore = MemoryVaultDevicePepperStore();
        final failingUpgradeService = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          databaseRekeyer: (_, __) async {
            throw StateError('Simulated SQLCipher rekey failure');
          },
          devicePepperStore: pepperStore,
          prefs: prefs,
          kdfIterations: testIterations + 50000,
        );

        final unlocked =
            await failingUpgradeService.unlockVault('UpgradeFailPass!1');
        addTearDown(unlocked.close);

        // Unlock MUST succeed with valid open database and 0 failed attempts.
        expect(failingUpgradeService.failedUnlockAttempts, 0);
        final checkRows =
            await unlocked.customSelect('SELECT 1 AS ok;').get();
        expect(checkRows.single.read<int>('ok'), 1);

        // Pending metadata and fresh pepper were cleaned up so original metadata still unlocks!
        expect(failingUpgradeService.pendingVaultMetaFile.existsSync(), isFalse);
        expect(pepperStore.hasPepper, isFalse);
        final meta = await VaultMetadata.readFromFile(
          failingUpgradeService.vaultMetaFile,
        );
        expect(meta!.iterations, testIterations);
        expect(meta.keystoreBound, isFalse);
      },
    );

    test(
      'V-12: retrying createVault after vault is already committed throws StateError and never deletes vault',
      () async {
        final fakeCipher = _RenameAwareFakeCipher();
        final pepperStore = MemoryVaultDevicePepperStore();
        final service = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          devicePepperStore: pepperStore,
          requireDevicePepper: true,
          prefs: prefs,
          kdfIterations: testIterations,
        );

        final db = await service.createVault('CommittedVault!12');
        await db.close();

        final metaBefore = await service.vaultMetaFile.readAsString();
        final vaultBefore = await service.vaultFile.readAsString();

        await expectLater(
          service.createVault('DifferentPass!999', allowOverwriteOrphan: true),
          throwsA(isA<StateError>()),
        );

        expect(service.vaultFile.existsSync(), isTrue);
        expect(service.vaultMetaFile.existsSync(), isTrue);
        expect(await service.vaultFile.readAsString(), vaultBefore);
        expect(await service.vaultMetaFile.readAsString(), metaBefore);
        expect(pepperStore.hasPepper, isTrue);
      },
    );
  });

  group('S18: Vault robustness part 2 (V-2, V-11, V-Missed-2)', () {
    late Directory tempDir;
    late SharedPreferences prefs;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('vault_s18_test_');
      SharedPreferences.setMockInitialValues(<String, Object>{});
      prefs = await SharedPreferences.getInstance();
    });

    tearDown(() async {
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    test(
      'V-2: unlockVault best-effort zero-overwrites and deletes leftover legacy database.sqlite/-wal/-shm',
      () async {
        final fakeCipher = _RenameAwareFakeCipher();
        final service = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );

        final created = await service.createVault('CleanupLegacy!123');
        await created.close();

        // Simulate crash between vault_meta.json commit and legacy DB deletion.
        final wal = File('${service.legacyPlaintextDbFile.path}-wal');
        final shm = File('${service.legacyPlaintextDbFile.path}-shm');
        await service.legacyPlaintextDbFile.writeAsString('leftover-plaintext');
        await wal.writeAsString('leftover-wal');
        await shm.writeAsString('leftover-shm');

        final unlocked = await service.unlockVault('CleanupLegacy!123');
        await unlocked.close();

        expect(service.legacyPlaintextDbFile.existsSync(), isFalse);
        expect(wal.existsSync(), isFalse);
        expect(shm.existsSync(), isFalse);
      },
    );

    test(
      'V-11: storage/IO/busy/corrupt SQLite errors throw VaultStorageException without incrementing failure throttle',
      () async {
        final fakeCipher = _RenameAwareFakeCipher();
        final baseService = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );
        final created = await baseService.createVault('StorageError!1234');
        await created.close();

        // Storage / I/O / busy / corrupt / FS errors MUST throw VaultStorageException
        // and MUST NOT increment failedUnlockAttempts!
        final storageErrors = <Object>[
          SqliteException(13, 'database or disk is full'),
          SqliteException(5, 'database is locked'),
          SqliteException(10, 'disk I/O error'),
          SqliteException(11, 'database disk image is malformed'),
          DriftWrappedException(
            message: 'wrapped disk full',
            cause: SqliteException(
              13,
              "disk full near x'0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'",
            ),
          ),
          const FileSystemException('No space left on device'),
        ];

        for (final injectedError in storageErrors) {
          final storageFailService = VaultService(
            tempDir.path,
            prefs: prefs,
            kdfIterations: testIterations,
            databaseOpener: (_, __) => throw injectedError,
          );
          await expectLater(
            storageFailService.unlockVault('StorageError!1234'),
            throwsA(
              isA<VaultStorageException>().having(
                (e) => e.message,
                'redacted message',
                isNot(contains('0123456789abcdef0123456789abcdef')),
              ),
            ),
          );
          expect(
            storageFailService.failedUnlockAttempts,
            0,
            reason:
                'Storage error $injectedError must NOT increment failed attempts',
          );
        }

        // Wrong-key SQLite errors MUST throw InvalidVaultPassphraseException and increment throttle!
        final wrongKeyErrors = <SqliteException>[
          SqliteException(26, 'file is not a database'),
          SqliteException(1, 'HMAC check failed'),
          SqliteException(1, 'wrong passphrase provided'),
        ];
        var expectedFailures = 0;
        for (final wrongKeyError in wrongKeyErrors) {
          final wrongKeyService = VaultService(
            tempDir.path,
            prefs: prefs,
            kdfIterations: testIterations,
            databaseOpener: (_, __) => throw wrongKeyError,
          );
          await expectLater(
            wrongKeyService.unlockVault('WrongPass!123456'),
            throwsA(isA<InvalidVaultPassphraseException>()),
          );
          expectedFailures++;
          expect(wrongKeyService.failedUnlockAttempts, expectedFailures);
        }
      },
    );

    test(
      'V-Missed-2: unlock throttle resists forward wall-clock jump across restart via elapsedRealtime and re-anchors on backward jump',
      () async {
        var wallNow = DateTime.utc(2026, 12, 6, 10, 0, 0);
        var monotonic = Duration.zero;
        var realtimeMs = 500000;

        VaultService buildService({bool withRealtime = true}) {
          return VaultService(
            tempDir.path,
            databaseOpener: (file, keyHex) {
              if (!file.existsSync()) {
                file.parent.createSync(recursive: true);
                file.writeAsStringSync('vault');
                return AppDatabase.forTesting(NativeDatabase.memory());
              }
              throw SqliteException(26, 'file is not a database');
            },
            prefs: prefs,
            kdfIterations: testIterations,
            nowProvider: () => wallNow,
            monotonicElapsedProvider: () => monotonic,
            elapsedRealtimeMsProvider: withRealtime ? () => realtimeMs : null,
          );
        }

        final service1 = buildService();
        final created = await service1.createVault('ThrottleHard!1234');
        await created.close();

        // Trigger 3 failures -> 2s backoff anchored to realtimeMs=500000.
        for (var i = 0; i < 3; i++) {
          await expectLater(
            service1.unlockVault('WrongPass!$i$i$i$i'),
            throwsA(isA<InvalidVaultPassphraseException>()),
          );
        }
        expect(service1.getRemainingBackoff(), const Duration(seconds: 2));

        // 1. Simulate app restart + attacker jumping wall clock FORWARD by 2 hours
        //    while realtimeMs only advanced 500ms -> STILL LOCKED OUT for 1500ms!
        wallNow = wallNow.add(const Duration(hours: 2));
        realtimeMs += 500;
        final restartedForward = buildService();
        expect(
          restartedForward.getRemainingBackoff(),
          const Duration(milliseconds: 1500),
        );
        await expectLater(
          restartedForward.unlockVault('ThrottleHard!1234'),
          throwsA(isA<VaultLockedOutException>()),
        );

        // Advance realtimeMs past 2s -> backoff clears cleanly.
        realtimeMs += 1500;
        expect(restartedForward.getRemainingBackoff(), Duration.zero);

        // 2. Now test backward wall-clock jump WITHOUT elapsedRealtime (cross-restart):
        //    Trigger failure #4 (5s backoff), then jump wall clock BACKWARD by 3 hours!
        final wallOnly1 = buildService(withRealtime: false);
        await expectLater(
          wallOnly1.unlockVault('WrongPass!4444'),
          throwsA(isA<InvalidVaultPassphraseException>()),
        );
        expect(wallOnly1.getRemainingBackoff(), const Duration(seconds: 5));

        wallNow = wallNow.subtract(const Duration(hours: 3));
        final wallOnlyRestarted = buildService(withRealtime: false);
        // Must clamp to 5s and re-anchor (NOT freeze for 3 hours!).
        expect(
          wallOnlyRestarted.getRemainingBackoff(),
          const Duration(seconds: 5),
        );

        // Advancing wall clock + monotonic by 5s clears lockout completely!
        wallNow = wallNow.add(const Duration(seconds: 5));
        monotonic += const Duration(seconds: 5);
        expect(wallOnlyRestarted.getRemainingBackoff(), Duration.zero);
      },
    );
  });

  group('S19: Complete wipe, accurate plaintext inventory, and LAN allowlist UI', () {
    late Directory rootTemp;
    late Directory dataDir;
    late Directory supportDir;
    late Directory tempDir;
    late Directory cacheDir;
    late SharedPreferences prefs;

    setUp(() async {
      rootTemp = await Directory.systemTemp.createTemp('vault_s19_test_');
      dataDir = Directory(p.join(rootTemp.path, 'NativeTavern'))..createSync();
      supportDir = Directory(p.join(rootTemp.path, 'support'))..createSync();
      tempDir = Directory(p.join(rootTemp.path, 'tmp'))..createSync();
      cacheDir = Directory(p.join(rootTemp.path, 'cache'))..createSync();
      SharedPreferences.setMockInitialValues(<String, Object>{});
      prefs = await SharedPreferences.getInstance();
    });

    tearDown(() async {
      LanHttpAllowlistStore.instance.replaceForTesting(const <String>[]);
      InitializationService.resetForTesting();
      if (rootTemp.existsSync()) {
        await rootTemp.delete(recursive: true);
      }
    });

    test(
      'wipeVault deletes supportDir, tempDir, cacheDir, invokes external cleanup callback, and isolates errors',
      () async {
        final fakeCipher = _RenameAwareFakeCipher();
        final pepperStore = MemoryVaultDevicePepperStore();
        final service = VaultService(
          dataDir.path,
          databaseOpener: fakeCipher.open,
          devicePepperStore: pepperStore,
          requireDevicePepper: true,
          prefs: prefs,
          kdfIterations: testIterations,
        );

        final db = await service.createVault('WipeEverything!12');
        await db.close();

        // Populate support (RPG drafts), temp (exports/audio), cache (images), and chat_images.
        final draftFile = File(p.join(supportDir.path, 'rpg_drafts', 'draft1.json'));
        final tempExport = File(p.join(tempDir.path, 'chat_export.txt'));
        final cachedImg = File(p.join(cacheDir.path, 'img_cache', 'a.jpg'));
        final chatImg = File(p.join(rootTemp.path, 'chat_images', 'x.png'));
        for (final f in <File>[draftFile, tempExport, cachedImg, chatImg]) {
          f.parent.createSync(recursive: true);
          f.writeAsStringSync('sensitive-content');
        }
        await prefs.setString('user_pref', 'secret');
        await prefs.setBool(VaultService.flagSecurePrefsKey, true);

        var externalCleanupCalled = false;
        await service.wipeVault(
          prefs: prefs,
          documentsDirectory: rootTemp,
          supportDir: supportDir,
          tempDir: tempDir,
          cacheDir: cacheDir,
          onClearExternalSecretsAndCaches: () async {
            externalCleanupCalled = true;
            // Even if external cleanup throws, pepper & prefs wipe must still finish!
            throw StateError('Simulated partial cache error');
          },
        );

        expect(externalCleanupCalled, isTrue);
        expect(service.vaultFile.existsSync(), isFalse);
        expect(draftFile.existsSync(), isFalse);
        expect(tempExport.existsSync(), isFalse);
        expect(cachedImg.existsSync(), isFalse);
        expect(chatImg.existsSync(), isFalse);
        // Root OS directories themselves stay intact (only contents cleared).
        expect(supportDir.existsSync(), isTrue);
        expect(tempDir.existsSync(), isTrue);
        expect(cacheDir.existsSync(), isTrue);
        expect(pepperStore.hasPepper, isFalse);
        expect(prefs.containsKey('user_pref'), isFalse);
        expect(prefs.getBool(VaultService.flagSecurePrefsKey), isTrue);
      },
    );

    testWidgets(
      'VaultGateApp wipe wires support/temp/cache dirs, clears LAN allowlist, and invokes external cleanup',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1200, 1600);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        final fakeCipher = _RenameAwareFakeCipher();
        final vaultService = VaultService(
          dataDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );
        vaultService.vaultFile.writeAsStringSync('orphan-to-wipe');

        final draftFile = File(p.join(supportDir.path, 'draft.json'))
          ..writeAsStringSync('rpg-draft');
        final tempFile = File(p.join(tempDir.path, 'tts.wav'))
          ..writeAsStringSync('audio');
        final cacheFile = File(p.join(cacheDir.path, 'cached.png'))
          ..writeAsStringSync('img');

        await LanHttpAllowlistStore.instance.attachPreferences(prefs);
        await LanHttpAllowlistStore.instance.allowHost('192.168.1.42:11434');
        expect(
          LanHttpAllowlistStore.instance.allowedHosts,
          contains('192.168.1.42:11434'),
        );

        var extraCleanupInvoked = false;
        await tester.pumpWidget(
          VaultGateApp(
            vaultService: vaultService,
            prefs: prefs,
            wipeCountdownDuration: Duration.zero,
            documentsDirProvider: () async => rootTemp,
            supportDirProvider: () async => supportDir,
            tempDirProvider: () async => tempDir,
            cacheDirProvider: () async => cacheDir,
            onClearExternalSecretsAndCaches: () async {
              extraCleanupInvoked = true;
            },
          ),
        );
        await tester.pumpAndSettle();

        await tester.tap(find.byKey(const Key('vault-wipe-button')));
        await tester.pumpAndSettle();
        await tester.enterText(
          find.byKey(const Key('vault-wipe-confirm-field')),
          'DELETE',
        );
        await tester.pump();
        await tester.tap(find.byKey(const Key('vault-wipe-confirm-button')));
        await tester.pump();
        await _waitForFinder(tester, find.text('Create Encrypted Vault'));
        await tester.pumpAndSettle();

        expect(extraCleanupInvoked, isTrue);
        expect(draftFile.existsSync(), isFalse);
        expect(tempFile.existsSync(), isFalse);
        expect(cacheFile.existsSync(), isFalse);
        expect(LanHttpAllowlistStore.instance.allowedHosts, isEmpty);
      },
    );

    testWidgets(
      'SecuritySettingsScreen displays accurate plaintext storage inventory and allows revoking opted-in LAN HTTP hosts',
      (WidgetTester tester) async {
        final lanStore = LanHttpAllowlistStore();
        await lanStore.allowHost('192.168.1.50:11434');
        await lanStore.allowHost('10.0.0.5:8080');

        final controller = CallbackVaultController(
          initialState: const VaultSecurityState(
            cipherVersion: '4.6.1 community',
          ),
        );

        await tester.pumpWidget(
          ProviderScope(
            overrides: <Override>[
              vaultControllerProvider.overrideWithValue(controller),
            ],
            child: MaterialApp(
              theme: AppTheme.darkTheme,
              home: SecuritySettingsScreen(lanAllowlistStore: lanStore),
            ),
          ),
        );
        await tester.pumpAndSettle();

        // Accurate plaintext storage inventory (S19).
        expect(find.textContaining('mcp/settings.json'), findsOneWidget);
        expect(find.textContaining('backups/'), findsOneWidget);
        expect(find.textContaining('RPG drafts'), findsOneWidget);
        expect(find.textContaining('temporary exports'), findsOneWidget);
        expect(
          find.textContaining('audit/external_calls.jsonl'),
          findsOneWidget,
        );

        // Opted-in LAN HTTP hosts appear with Revoke actions (S5 / S19).
        final hostTile =
            find.byKey(const Key('security-lan-host-192.168.1.50:11434'));
        await tester.scrollUntilVisible(
          hostTile,
          200,
          scrollable: find.byType(Scrollable),
        );
        await tester.pumpAndSettle();
        expect(hostTile, findsOneWidget);
        expect(
          find.byKey(const Key('security-lan-host-10.0.0.5:8080')),
          findsOneWidget,
        );

        // Revoke 192.168.1.50:11434.
        await tester.tap(
          find.byKey(const Key('security-lan-revoke-192.168.1.50:11434')),
        );
        await tester.pumpAndSettle();

        expect(lanStore.allowedHosts, <String>{'10.0.0.5:8080'});
        expect(hostTile, findsNothing);
        expect(
          find.byKey(const Key('security-lan-host-10.0.0.5:8080')),
          findsOneWidget,
        );

        // Revoke last host -> shows empty-state tile.
        await tester.tap(
          find.byKey(const Key('security-lan-revoke-10.0.0.5:8080')),
        );
        await tester.pumpAndSettle();

        expect(lanStore.allowedHosts, isEmpty);
        expect(
          find.byKey(const Key('security-lan-allowlist-empty')),
          findsOneWidget,
        );
      },
    );
  });

  group('S20: Background timer auto-lock and proactive elapsedRealtime capture', () {
    late Directory tempDir;

    setUp(() async {
      InitializationService.resetForTesting();
      tempDir = await Directory.systemTemp.createTemp('vault_s20_test_');
    });

    tearDown(() async {
      const channel = MethodChannel(AndroidSecurityChannel.channelName);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
      InitializationService.resetForTesting();
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    testWidgets(
      'locks promptly while still backgrounded when Timer(timeout) fires before resume',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1200, 1600);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        const channel = MethodChannel(AndroidSecurityChannel.channelName);
        final flagSecureCalls = <bool>[];
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, (MethodCall call) async {
          if (call.method == AndroidSecurityChannel.setFlagSecureMethod) {
            final args = call.arguments as Map<Object?, Object?>;
            flagSecureCalls.add(args['enabled'] as bool);
            return true;
          }
          return null;
        });

        SharedPreferences.setMockInitialValues(<String, Object>{
          'builtin_worldinfos_loaded': true,
          VaultService.flagSecurePrefsKey: false,
        });
        final prefs = await SharedPreferences.getInstance();
        final fakeCipher = _RenameAwareFakeCipher();
        final vaultService = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );

        // Keep monotonic & wall clock frozen at 0 so ONLY the active background
        // Timer(timeout) can trigger the lock!
        final fixedWall = DateTime.utc(2026, 12, 6, 12, 0, 0);

        await tester.pumpWidget(
          VaultGateApp(
            vaultService: vaultService,
            prefs: prefs,
            monotonicElapsedProvider: () => Duration.zero,
            wallClockProvider: () => fixedWall,
            unlockedAppBuilder: (_) => const MaterialApp(
              home: Scaffold(body: Text('BG_TIMER_UNLOCKED')),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('vault-passphrase-field')),
          'BgTimerPass!1234',
        );
        await tester.enterText(
          find.byKey(const Key('vault-confirm-field')),
          'BgTimerPass!1234',
        );
        await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
        await tester.pump();
        await tester.tap(find.byKey(const Key('vault-submit-button')));
        await tester.pump();
        await _waitForFinder(tester, find.text('BG_TIMER_UNLOCKED'));
        await tester.pumpAndSettle();

        expect(flagSecureCalls, <bool>[true, false]);
        final activeDb = InitializationService.database;

        // Move to background and advance fake timer by 30s (< 1m): still unlocked.
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        await tester.pump(const Duration(seconds: 30));
        expect(InitializationService.database, same(activeDb));
        expect(flagSecureCalls, <bool>[true, false]);

        // Advance past 1-minute timeout WITHOUT resuming: Timer fires while
        // still backgrounded, immediately clearing InitializationService,
        // forcing FLAG_SECURE=true, and closing AppDatabase!
        await tester.pump(const Duration(seconds: 31));
        expect(() => InitializationService.database, throwsStateError);
        expect(flagSecureCalls, <bool>[true, false, true]);
        Object? dbClosedError;
        await tester.runAsync(() async {
          try {
            await activeDb.customSelect('SELECT 1;').get();
          } catch (error) {
            dbClosedError = error;
          }
        });
        expect(dbClosedError, isA<StateError>());

        // Even with 0ms monotonic/wall-clock delta on resume, UI is ALREADY locked.
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();
        expect(find.text('Unlock Sanctum Vault'), findsOneWidget);
        expect(find.text('BG_TIMER_UNLOCKED'), findsNothing);
      },
    );

    testWidgets(
      'cancels background Timer on early resume so foreground session is not locked',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1200, 1600);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        SharedPreferences.setMockInitialValues(<String, Object>{
          'builtin_worldinfos_loaded': true,
        });
        final prefs = await SharedPreferences.getInstance();
        final fakeCipher = _RenameAwareFakeCipher();
        final vaultService = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );

        var monotonic = Duration.zero;
        var wall = DateTime.utc(2026, 12, 6, 12, 0, 0);

        await tester.pumpWidget(
          VaultGateApp(
            vaultService: vaultService,
            prefs: prefs,
            monotonicElapsedProvider: () => monotonic,
            wallClockProvider: () => wall,
            unlockedAppBuilder: (_) => const MaterialApp(
              home: Scaffold(body: Text('EARLY_RESUME_UNLOCKED')),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('vault-passphrase-field')),
          'EarlyResume!1234',
        );
        await tester.enterText(
          find.byKey(const Key('vault-confirm-field')),
          'EarlyResume!1234',
        );
        await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
        await tester.pump();
        await tester.tap(find.byKey(const Key('vault-submit-button')));
        await tester.pump();
        await _waitForFinder(tester, find.text('EARLY_RESUME_UNLOCKED'));
        await tester.pumpAndSettle();

        // Pause for 20s (< 1 minute), then resume.
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        monotonic += const Duration(seconds: 20);
        wall = wall.add(const Duration(seconds: 20));
        await tester.pump(const Duration(seconds: 20));
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await tester.pumpAndSettle();

        // Advance 2 more minutes while in foreground -> must stay unlocked!
        await tester.pump(const Duration(minutes: 2));
        expect(find.text('EARLY_RESUME_UNLOCKED'), findsOneWidget);
      },
    );

    testWidgets(
      'proactively captured elapsedRealtime baseline locks on resume even when pause-time platform call never returns',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1200, 1600);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(tester.view.reset);

        const channel = MethodChannel(AndroidSecurityChannel.channelName);
        var realtimeCalls = 0;
        var suspendPauseCall = false;
        final hangingPauseCompleter = Completer<int?>();
        var currentRealtimeMs = 100000;

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, (MethodCall call) async {
          if (call.method == AndroidSecurityChannel.setFlagSecureMethod) {
            return true;
          }
          if (call.method == AndroidSecurityChannel.elapsedRealtimeMsMethod) {
            realtimeCalls++;
            if (suspendPauseCall) {
              // Simulate Android suspending the isolate before pause-time
              // platform response arrives!
              suspendPauseCall = false;
              return hangingPauseCompleter.future;
            }
            return currentRealtimeMs;
          }
          return null;
        });

        SharedPreferences.setMockInitialValues(<String, Object>{
          'builtin_worldinfos_loaded': true,
        });
        final prefs = await SharedPreferences.getInstance();
        final fakeCipher = _RenameAwareFakeCipher();
        final vaultService = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );

        var wall = DateTime.utc(2026, 12, 6, 12, 0, 0);

        await tester.pumpWidget(
          VaultGateApp(
            vaultService: vaultService,
            prefs: prefs,
            monotonicElapsedProvider: () => Duration.zero,
            wallClockProvider: () => wall,
            unlockedAppBuilder: (_) => const MaterialApp(
              home: Scaffold(body: Text('PROACTIVE_RT_UNLOCKED')),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('vault-passphrase-field')),
          'ProactiveRT!1234',
        );
        await tester.enterText(
          find.byKey(const Key('vault-confirm-field')),
          'ProactiveRT!1234',
        );
        await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
        await tester.pump();
        await tester.tap(find.byKey(const Key('vault-submit-button')));
        await tester.pump();
        await _waitForFinder(tester, find.text('PROACTIVE_RT_UNLOCKED'));
        await tester.pumpAndSettle();

        // Proactive baseline must already have been captured upon unlock.
        expect(realtimeCalls, greaterThanOrEqualTo(1));

        // Now pause with a hanging pause-time elapsedRealtime query!
        suspendPauseCall = true;
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);

        // Simulate 2 minutes of deep sleep (while stopwatch stayed 0 and wall clock jumped backward!).
        currentRealtimeMs += 120 * 1000;
        wall = wall.subtract(const Duration(minutes: 10));

        // Resume -> must lock using the proactively captured synchronous baseline!
        tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await _waitForFinder(tester, find.text('Unlock Sanctum Vault'));
        await tester.pumpAndSettle();

        expect(find.text('Unlock Sanctum Vault'), findsOneWidget);
        expect(find.text('PROACTIVE_RT_UNLOCKED'), findsNothing);
      },
    );
  });

  group('H7: Device-credential authentication before vault wipe', () {
    test('AndroidSecurityChannel.authenticateDeviceCredentials maps outcomes and fails closed on errors',
        () async {
      const channel = MethodChannel(AndroidSecurityChannel.channelName);
      String? mockResponse;
      bool throwPlatformError = false;
      bool throwMissingPlugin = false;

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (call) async {
        if (call.method ==
            AndroidSecurityChannel.authenticateDeviceCredentialsMethod) {
          if (throwMissingPlugin) {
            throw MissingPluginException();
          }
          if (throwPlatformError) {
            throw PlatformException(code: 'AUTH_ERROR');
          }
          return mockResponse;
        }
        return null;
      });
      addTearDown(() {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, null);
      });

      const security = AndroidSecurityChannel();
      mockResponse = 'authenticated';
      expect(
        await security.authenticateDeviceCredentials(
          title: 'Confirm',
          reason: 'Wipe',
        ),
        DeviceCredentialAuthResult.authenticated,
      );

      mockResponse = 'noDeviceLock';
      expect(
        await security.authenticateDeviceCredentials(
          title: 'Confirm',
          reason: 'Wipe',
        ),
        DeviceCredentialAuthResult.noDeviceLock,
      );

      mockResponse = 'cancelled';
      expect(
        await security.authenticateDeviceCredentials(
          title: 'Confirm',
          reason: 'Wipe',
        ),
        DeviceCredentialAuthResult.cancelled,
      );

      mockResponse = 'unexpected';
      expect(
        await security.authenticateDeviceCredentials(
          title: 'Confirm',
          reason: 'Wipe',
        ),
        DeviceCredentialAuthResult.cancelled,
      );

      throwPlatformError = true;
      expect(
        await security.authenticateDeviceCredentials(
          title: 'Confirm',
          reason: 'Wipe',
        ),
        DeviceCredentialAuthResult.cancelled,
      );

      throwPlatformError = false;
      throwMissingPlugin = true;
      expect(
        await security.authenticateDeviceCredentials(
          title: 'Confirm',
          reason: 'Wipe',
        ),
        DeviceCredentialAuthResult.unsupported,
      );
    });

    testWidgets(
      'VaultGateApp aborts wipe and preserves vault when device credential auth is cancelled, and wipes when authenticated',
      (WidgetTester tester) async {
        tester.view.physicalSize = const Size(1000, 1400);
        tester.view.devicePixelRatio = 1.0;
        addTearDown(() {
          tester.view.resetPhysicalSize();
          tester.view.resetDevicePixelRatio();
        });
        const channel = MethodChannel(AndroidSecurityChannel.channelName);
        var authOutcome = 'cancelled';
        var authCalls = 0;

        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(channel, (call) async {
          if (call.method ==
              AndroidSecurityChannel.authenticateDeviceCredentialsMethod) {
            authCalls++;
            return authOutcome;
          }
          if (call.method == AndroidSecurityChannel.setFlagSecureMethod) {
            return true;
          }
          return null;
        });
        addTearDown(() {
          TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
              .setMockMethodCallHandler(channel, null);
        });

        final tempDir = Directory.systemTemp.createTempSync('vault_h7_wipe_');
        addTearDown(() {
          if (tempDir.existsSync()) tempDir.deleteSync(recursive: true);
        });
        SharedPreferences.setMockInitialValues(<String, Object>{
          'builtin_worldinfos_loaded': true,
        });
        final prefs = await SharedPreferences.getInstance();
        final fakeCipher = _RenameAwareFakeCipher();
        final vaultService = VaultService(
          tempDir.path,
          databaseOpener: fakeCipher.open,
          prefs: prefs,
          kdfIterations: testIterations,
        );

        VaultController? capturedController;
        await tester.pumpWidget(
          VaultGateApp(
            vaultService: vaultService,
            prefs: prefs,
            unlockedAppBuilder: (_) => MaterialApp(
              home: Scaffold(
                body: Consumer(
                  builder: (context, ref, _) {
                    capturedController = ref.watch(vaultControllerProvider);
                    return const Text('H7_UNLOCKED');
                  },
                ),
              ),
            ),
          ),
        );
        await tester.pumpAndSettle();

        await tester.enterText(
          find.byKey(const Key('vault-passphrase-field')),
          'DeviceLockGuard!2026',
        );
        await tester.enterText(
          find.byKey(const Key('vault-confirm-field')),
          'DeviceLockGuard!2026',
        );
        await tester.tap(find.byKey(const Key('vault-ack-checkbox')));
        await tester.pump();
        await tester.tap(find.byKey(const Key('vault-submit-button')));
        await tester.pump();
        await _waitForFinder(tester, find.text('H7_UNLOCKED'));
        await tester.pumpAndSettle();

        expect(capturedController, isNotNull);
        expect(vaultService.vaultFile.existsSync(), isTrue);

        // 1. Cancelled device auth MUST abort wipe and preserve vault files.
        await expectLater(
          capturedController!.wipeVault(),
          throwsA(isA<VaultWipeCancelledException>()),
        );
        expect(authCalls, 1);
        expect(vaultService.vaultFile.existsSync(), isTrue);
        expect(find.text('H7_UNLOCKED'), findsOneWidget);

        // 2. Successful device auth proceeds with wipe cleanly.
        authOutcome = 'authenticated';
        await tester.runAsync(() => capturedController!.wipeVault());
        await tester.pumpAndSettle();
        expect(authCalls, 2);
        expect(vaultService.vaultFile.existsSync(), isFalse);
      },
    );
  });
}
