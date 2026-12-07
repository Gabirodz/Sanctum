import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_device_pepper.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_metadata.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:path/path.dart' as p;
import 'package:shared_preferences/shared_preferences.dart';

/// Simulates a SQLCipher-protected file registry in unit tests without
/// requiring native `libsqlcipher.so` on the host test runner.
class _FakeSqlCipherEngine {
  final Map<String, String> _keysByPath = <String, String>{};
  final List<String> rekeyHistory = <String>[];

  AppDatabase open(File file, String rawKeyHex) {
    if (!AppDatabase.isValidRawKeyHex(rawKeyHex)) {
      throw ArgumentError('Invalid 64-hex key.');
    }
    final path = file.path;
    if (!_keysByPath.containsKey(path)) {
      file.parent.createSync(recursive: true);
      file.writeAsStringSync('encrypted-vault-stub:$path');
      _keysByPath[path] = rawKeyHex;
    } else if (_keysByPath[path] != rawKeyHex) {
      throw SqliteException(26, 'file is not a database');
    }
    return AppDatabase.forTesting(NativeDatabase.memory());
  }

  Future<void> rekey(File file, AppDatabase db, String newRawKeyHex) async {
    await db.rekeyEncryptedDatabase(newRawKeyHex);
    _keysByPath[file.path] = newRawKeyHex;
    rekeyHistory.add(newRawKeyHex);
  }

  void clear(File file) {
    _keysByPath.remove(file.path);
  }
}

void main() {
  setUpAll(() {
    driftRuntimeOptions.dontWarnAboutMultipleDatabases = true;
  });

  group('VaultService', () {
    late Directory tempDir;
    late SharedPreferences prefs;
    late _FakeSqlCipherEngine fakeCipher;
    late VaultService vaultService;

    const testIterations = VaultMetadata.minIterations;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('vault_service_test_');
      SharedPreferences.setMockInitialValues(<String, Object>{});
      prefs = await SharedPreferences.getInstance();
      fakeCipher = _FakeSqlCipherEngine();
      vaultService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        databaseRekeyer: (db, newKeyHex) =>
            fakeCipher.rekey(vaultService.vaultFile, db, newKeyHex),
        plaintextDatabaseMigrator: ({
          required sourcePlaintextFile,
          required destinationVaultFile,
          required rawKeyHex,
        }) async {
          return const <String, int>{};
        },
        prefs: prefs,
        kdfIterations: testIterations,
      );
    });

    tearDown(() async {
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    test(
      'createVault creates metadata and purges legacy plaintext DB and prefs',
      () async {
        // Seed legacy unencrypted DB + journal files.
        final legacyDb = vaultService.legacyPlaintextDbFile;
        final legacyWal = File('${legacyDb.path}-wal');
        final legacyShm = File('${legacyDb.path}-shm');
        await legacyDb.writeAsString('plaintext-sqlite');
        await legacyWal.writeAsString('plaintext-wal');
        await legacyShm.writeAsString('plaintext-shm');
        expect(vaultService.hasLegacyPlaintextDatabase(), isTrue);

        // Seed legacy plaintext SharedPreferences secrets + non-secret prefs.
        await prefs.setString('llm_config', '{"apiKey":"sk-secret"}');
        await prefs.setString('app_settings', '{"theme":"dark"}');
        await prefs.setString('connection_profiles', '[{"apiKey":"sk-2"}]');
        await prefs.setString('global_chat_background', '/tmp/bg.png');
        await prefs.setString('custom_themes', '[]');
        await prefs.setString('llm_provider_config_openai', '{"apiKey":"sk"}');
        await prefs.setString('llm_provider_config_claude', '{"apiKey":"sk"}');
        await prefs.setString('character_background_char1', '/tmp/c1.png');
        await prefs.setString(
          VaultAutoLockTimeout.prefsKey,
          VaultAutoLockTimeout.oneMinute.toStorageValue(),
        );
        await prefs.setBool(VaultService.flagSecurePrefsKey, true);

        final db = await vaultService.createVault('MyStr0ng!VaultPass');
        addTearDown(db.close);

        expect(vaultService.hasExistingVault(), isTrue);
        expect(vaultService.vaultFile.existsSync(), isTrue);
        expect(vaultService.vaultMetaFile.existsSync(), isTrue);

        // Legacy plaintext SQLite artifacts must be deleted.
        expect(legacyDb.existsSync(), isFalse);
        expect(legacyWal.existsSync(), isFalse);
        expect(legacyShm.existsSync(), isFalse);
        expect(vaultService.hasLegacyPlaintextDatabase(), isFalse);

        // Legacy plaintext SharedPreferences keys must be purged.
        expect(prefs.containsKey('llm_config'), isFalse);
        expect(prefs.containsKey('app_settings'), isFalse);
        expect(prefs.containsKey('connection_profiles'), isFalse);
        expect(prefs.containsKey('global_chat_background'), isFalse);
        expect(prefs.containsKey('custom_themes'), isFalse);
        expect(prefs.containsKey('llm_provider_config_openai'), isFalse);
        expect(prefs.containsKey('llm_provider_config_claude'), isFalse);
        expect(prefs.containsKey('character_background_char1'), isFalse);

        // Non-secret boot preferences must remain intact.
        expect(
          prefs.getString(VaultAutoLockTimeout.prefsKey),
          VaultAutoLockTimeout.oneMinute.toStorageValue(),
        );
        expect(prefs.getBool(VaultService.flagSecurePrefsKey), isTrue);

        // Verify persisted metadata matches KDF settings.
        final meta = await VaultMetadata.readFromFile(vaultService.vaultMetaFile);
        expect(meta, isNotNull);
        expect(meta!.iterations, testIterations);
        expect(meta.kdf, VaultMetadata.defaultKdf);
        expect(meta.saltBytes, hasLength(VaultKeyDerivation.defaultSaltLength));
      },
    );

    test('createVault rejects invalid passphrase and cleans up on open failure', () async {
      await expectLater(
        vaultService.createVault('short'),
        throwsA(isA<ArgumentError>()),
      );
      await expectLater(
        vaultService.createVault('abcdefghijkl'),
        throwsA(isA<ArgumentError>()),
      );
      await expectLater(
        vaultService.createVault('aaaaaaaaaaaa'),
        throwsA(isA<ArgumentError>()),
      );
      expect(vaultService.hasExistingVault(), isFalse);

      final failingService = VaultService(
        tempDir.path,
        databaseOpener: (file, keyHex) {
          file.parent.createSync(recursive: true);
          file.writeAsStringSync('partial-file');
          throw StateError('SQLCipher is not active');
        },
        kdfIterations: testIterations,
      );

      await expectLater(
        failingService.createVault('ValidPassphrase!123'),
        throwsA(isA<StateError>()),
      );
      expect(failingService.vaultFile.existsSync(), isFalse);
      expect(failingService.vaultMetaFile.existsSync(), isFalse);
    });

    test('unlockVault opens with valid passphrase and rejects wrong passphrase', () async {
      final createdDb = await vaultService.createVault('CorrectPassphrase!99');
      await createdDb.close();

      // Wrong passphrase fails with InvalidVaultPassphraseException.
      await expectLater(
        vaultService.unlockVault('WrongPassphrase!00'),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
      await expectLater(
        vaultService.unlockVault(''),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );

      // Correct passphrase unlocks cleanly.
      final unlockedDb = await vaultService.unlockVault('CorrectPassphrase!99');
      addTearDown(unlockedDb.close);
      expect(await unlockedDb.readCipherVersion(), isNull);
    });

    test('unlockVault throws StateError when vault files are missing or SQLCipher fails closed', () async {
      await expectLater(
        vaultService.unlockVault('AnyPassphrase!123'),
        throwsA(isA<StateError>()),
      );

      // Create vault, then simulate fail-closed SQLCipher missing error.
      final createdDb = await vaultService.createVault('ValidPassphrase!123');
      await createdDb.close();

      final failClosedService = VaultService(
        tempDir.path,
        databaseOpener: (_, __) => throw StateError(
          'SQLCipher is not active; refusing to open unencrypted database.',
        ),
        kdfIterations: testIterations,
      );

      await expectLater(
        failClosedService.unlockVault('ValidPassphrase!123'),
        throwsA(isA<StateError>()),
      );
    });

    test('rekeyVault verifies current passphrase, rotates salt, and invokes rekey', () async {
      final openDb = await vaultService.createVault('InitialPass!1234');
      addTearDown(openDb.close);

      final metaBefore =
          await VaultMetadata.readFromFile(vaultService.vaultMetaFile);
      expect(metaBefore, isNotNull);

      // Reject wrong current passphrase without changing metadata or key.
      await expectLater(
        vaultService.rekeyVault(
          openDatabase: openDb,
          currentPassphrase: 'NotTheCurrentPass!',
          newPassphrase: 'BrandNewPass!5678',
        ),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
      expect(fakeCipher.rekeyHistory, isEmpty);
      expect(
        await VaultMetadata.readFromFile(vaultService.vaultMetaFile),
        equals(metaBefore),
      );

      // Reject too-short new passphrase.
      await expectLater(
        vaultService.rekeyVault(
          openDatabase: openDb,
          currentPassphrase: 'InitialPass!1234',
          newPassphrase: 'short',
        ),
        throwsA(isA<ArgumentError>()),
      );

      // Valid rekey updates salt, preserves createdAt, and invokes rekeyer.
      await vaultService.rekeyVault(
        openDatabase: openDb,
        currentPassphrase: 'InitialPass!1234',
        newPassphrase: 'BrandNewPass!5678',
      );

      expect(fakeCipher.rekeyHistory, hasLength(1));
      expect(
        AppDatabase.isValidRawKeyHex(fakeCipher.rekeyHistory.single),
        isTrue,
      );

      final metaAfter =
          await VaultMetadata.readFromFile(vaultService.vaultMetaFile);
      expect(metaAfter, isNotNull);
      expect(metaAfter!.saltHex, isNot(equals(metaBefore!.saltHex)));
      expect(metaAfter.createdAt, equals(metaBefore.createdAt));

      // Old passphrase no longer unlocks; new passphrase unlocks cleanly.
      await expectLater(
        vaultService.unlockVault('InitialPass!1234'),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
      final unlockedWithNew =
          await vaultService.unlockVault('BrandNewPass!5678');
      await unlockedWithNew.close();
    });

    test('R6: migrates legacy plaintext database, verifies row counts, and preserves plaintext DB on failure',
        () async {
      final legacyDbFile = vaultService.legacyPlaintextDbFile;
      final legacyWal = File('${legacyDbFile.path}-wal');
      final legacyShm = File('${legacyDbFile.path}-shm');
      await legacyDbFile.writeAsString('legacy-plaintext-bytes');
      await legacyWal.writeAsString('legacy-wal');
      await legacyShm.writeAsString('legacy-shm');

      // 1. If migration throws, plaintext DB MUST remain completely intact
      // and no partial vault files may remain.
      final failingMigratorService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        plaintextDatabaseMigrator: ({
          required sourcePlaintextFile,
          required destinationVaultFile,
          required rawKeyHex,
        }) async {
          await destinationVaultFile.writeAsString('partial-vault');
          throw const VaultMigrationException('Simulated sqlcipher_export failure');
        },
        prefs: prefs,
        kdfIterations: testIterations,
      );

      await expectLater(
        failingMigratorService.createVault('MigrateFailPass!123'),
        throwsA(isA<VaultMigrationException>()),
      );
      expect(legacyDbFile.existsSync(), isTrue);
      expect(await legacyDbFile.readAsString(), 'legacy-plaintext-bytes');
      expect(legacyWal.existsSync(), isTrue);
      expect(failingMigratorService.vaultFile.existsSync(), isFalse);
      expect(failingMigratorService.vaultMetaFile.existsSync(), isFalse);

      // 2. If row-count verification fails (migrated DB has fewer rows than source),
      // throw VaultMigrationException and preserve legacy plaintext DB intact.
      final mismatchService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        plaintextDatabaseMigrator: ({
          required sourcePlaintextFile,
          required destinationVaultFile,
          required rawKeyHex,
        }) async {
          return const <String, int>{'characters': 5}; // fakeCipher DB has 0
        },
        prefs: prefs,
        kdfIterations: testIterations,
      );
      await expectLater(
        mismatchService.createVault('MigrateMismatch!123'),
        throwsA(isA<VaultMigrationException>()),
      );
      expect(legacyDbFile.existsSync(), isTrue);
      expect(mismatchService.vaultFile.existsSync(), isFalse);

      // 3. When migration succeeds and per-table row counts match, vault opens
      // and legacy database.sqlite/-wal/-shm are deleted.
      final migratedBackingFile = File(p.join(tempDir.path, 'migrated_fixture.sqlite'));
      final seedDb = AppDatabase.forTesting(NativeDatabase(migratedBackingFile));
      await seedDb.into(seedDb.tags).insert(
            TagsCompanion.insert(
              id: 'tag-1',
              name: 'Migrated Tag',
              createdAt: DateTime.utc(2026, 12, 4),
            ),
          );
      await seedDb.close();

      final verifyingService = VaultService(
        tempDir.path,
        databaseOpener: (file, keyHex) {
          file.parent.createSync(recursive: true);
          if (!file.existsSync()) {
            migratedBackingFile.copySync(file.path);
          }
          return AppDatabase.forTesting(NativeDatabase(file));
        },
        plaintextDatabaseMigrator: ({
          required sourcePlaintextFile,
          required destinationVaultFile,
          required rawKeyHex,
        }) async {
          destinationVaultFile.parent.createSync(recursive: true);
          migratedBackingFile.copySync(destinationVaultFile.path);
          return const <String, int>{'tags': 1};
        },
        prefs: prefs,
        kdfIterations: testIterations,
      );
      final opened = await verifyingService.createVault('MigrateGood!1234');
      addTearDown(opened.close);
      expect(legacyDbFile.existsSync(), isFalse);
      expect(legacyWal.existsSync(), isFalse);
      expect(legacyShm.existsSync(), isFalse);
      expect(verifyingService.partialVaultFile.existsSync(), isFalse);
      final rows = await opened.select(opened.tags).get();
      expect(rows, hasLength(1));
      expect(rows.single.name, 'Migrated Tag');
    });

    test('R7: reads device pepper back after creation and fails closed when keystore is empty or corrupt on Android',
        () async {
      // 1. Empty pepper store with requireDevicePepper=true fails creation.
      final emptyPepperService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        devicePepperStore: _BrokenPepperStore(returnEmptyOnCreate: true),
        requireDevicePepper: true,
        prefs: prefs,
        kdfIterations: testIterations,
      );
      await expectLater(
        emptyPepperService.createVault('AndroidKeystore!123'),
        throwsA(isA<VaultKeystoreUnavailableException>()),
      );
      expect(emptyPepperService.vaultFile.existsSync(), isFalse);

      // 2. Read-back mismatch fails creation and cleans up pepper + vault.
      final corruptReadbackStore =
          _BrokenPepperStore(corruptReadBack: true);
      final corruptReadbackService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        devicePepperStore: corruptReadbackStore,
        requireDevicePepper: true,
        prefs: prefs,
        kdfIterations: testIterations,
      );
      await expectLater(
        corruptReadbackService.createVault('AndroidKeystore!123'),
        throwsA(isA<VaultKeystoreUnavailableException>()),
      );
      expect(corruptReadbackService.vaultFile.existsSync(), isFalse);
      expect(corruptReadbackStore.deletedCalled, isTrue);
    });

    test('R16: clamps metadata iterations on read and auto-upgrades legacy vaults on unlock',
        () async {
      // 1. Metadata iterations below min or above max are rejected immediately.
      for (final badIter in <int>[
        0,
        1,
        VaultMetadata.minIterations - 1,
        VaultMetadata.maxIterations + 1,
        999999999,
      ]) {
        await vaultService.vaultMetaFile.writeAsString(
          jsonEncode(<String, dynamic>{
            'schemaVersion': 1,
            'kdf': VaultMetadata.defaultKdf,
            'iterations': badIter,
            'saltHex': VaultKeyDerivation.bytesToHex(
              Uint8List.fromList(List<int>.filled(32, 0x11)),
            ),
            'createdAt': '2026-12-04T00:00:00Z',
            'updatedAt': '2026-12-04T00:00:00Z',
            'keystoreBound': false,
          }),
        );
        await expectLater(
          VaultMetadata.readFromFile(vaultService.vaultMetaFile),
          throwsA(isA<FormatException>()),
          reason: 'iterations=$badIter must be rejected on read',
        );
      }
      await vaultService.vaultMetaFile.delete();

      // 2. Create legacy unbound vault at minIterations (100,000), then unlock
      // with upgraded service (150,000 iterations + device pepper store).
      final legacyCreated = await vaultService.createVault('UpgradeVault!1234');
      await legacyCreated.close();

      final metaBefore =
          await VaultMetadata.readFromFile(vaultService.vaultMetaFile);
      expect(metaBefore!.iterations, VaultMetadata.minIterations);
      expect(metaBefore.keystoreBound, isFalse);

      final pepperStore = MemoryVaultDevicePepperStore();
      final upgradedIterations = VaultMetadata.minIterations + 50000;
      final upgradedService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        databaseRekeyer: (db, newKeyHex) =>
            fakeCipher.rekey(vaultService.vaultFile, db, newKeyHex),
        devicePepperStore: pepperStore,
        prefs: prefs,
        kdfIterations: upgradedIterations,
      );

      final unlocked = await upgradedService.unlockVault('UpgradeVault!1234');
      await unlocked.close();

      final metaAfter =
          await VaultMetadata.readFromFile(upgradedService.vaultMetaFile);
      expect(metaAfter!.iterations, upgradedIterations);
      expect(metaAfter.keystoreBound, isTrue);
      expect(pepperStore.hasPepper, isTrue);
      expect(fakeCipher.rekeyHistory, hasLength(1));

      // Subsequent unlock succeeds with the upgraded metadata + pepper.
      final reUnlocked = await upgradedService.unlockVault('UpgradeVault!1234');
      await reUnlocked.close();
    });

    test('R17 & R18: wipeVault deletes full data directory, media, audit log, chat_images, and prefs; audit log rotates under cap',
        () async {
      final docsDir = await Directory.systemTemp.createTemp('vault_wipe_docs_');
      addTearDown(() async {
        if (docsDir.existsSync()) await docsDir.delete(recursive: true);
      });
      final nativeDataPath = p.join(docsDir.path, 'NativeTavern');
      final service = VaultService(
        nativeDataPath,
        databaseOpener: fakeCipher.open,
        prefs: prefs,
        kdfIterations: testIterations,
      );

      final db = await service.createVault('FullWipePass!1234');
      await db.close();

      // Populate media, Live2D, MCP, chat_images, and audit log.
      final avatarFile = File(p.join(nativeDataPath, 'avatars', 'a.png'));
      final mcpFile = File(p.join(nativeDataPath, 'mcp', 'settings.json'));
      final chatImgFile = File(p.join(docsDir.path, 'chat_images', 'c.png'));
      await avatarFile.parent.create(recursive: true);
      await mcpFile.parent.create(recursive: true);
      await chatImgFile.parent.create(recursive: true);
      await avatarFile.writeAsBytes(const <int>[1, 2, 3]);
      await mcpFile.writeAsString('{"servers":[]}');
      await chatImgFile.writeAsBytes(const <int>[4, 5, 6]);

      // Verify R18 bounded rotation on FileExternalCallAuditRepository.
      final auditRepo = FileExternalCallAuditRepository(
        dataPath: nativeDataPath,
        maxFileBytes: 1024,
        maxEntries: 20,
      );
      for (var i = 0; i < 30; i++) {
        await auditRepo.record(
          ExternalCallAuditRecord.forRequest(
            requestUri: Uri.parse('https://api.example.com/v1/item/$i'),
            capabilityId: 'llm.chat',
            dataTypes: const {ExternalDataType.prompt},
            outcome: ExternalCallOutcome.succeeded,
            costAttribution: ExternalCostAttribution.userServiceAccount,
            statusCode: 200,
          ),
        );
      }
      final auditFile = File(p.join(nativeDataPath, 'audit', 'external_calls.jsonl'));
      expect(auditFile.existsSync(), isTrue);
      expect(await auditFile.length(), lessThanOrEqualTo(1024));
      final recentAudit = await auditRepo.readRecent(limit: 50);
      expect(recentAudit, isNotEmpty);

      await prefs.setString('custom_user_pref', 'should-be-wiped');
      await prefs.setBool(VaultService.flagSecurePrefsKey, true);

      await service.wipeVault(prefs: prefs);

      expect(service.vaultFile.existsSync(), isFalse);
      expect(avatarFile.existsSync(), isFalse);
      expect(mcpFile.existsSync(), isFalse);
      expect(auditFile.existsSync(), isFalse);
      expect(chatImgFile.existsSync(), isFalse);
      expect(prefs.containsKey('custom_user_pref'), isFalse);
      expect(prefs.getBool(VaultService.flagSecurePrefsKey), isTrue);
    });

    test('wipeVault removes all vault files, legacy files, and plaintext prefs', () async {
      final db = await vaultService.createVault('ToBeWiped!123456');
      await db.close();

      final vaultWal = File('${vaultService.vaultFile.path}-wal');
      final vaultShm = File('${vaultService.vaultFile.path}-shm');
      await vaultWal.writeAsString('wal');
      await vaultShm.writeAsString('shm');
      await vaultService.legacyPlaintextDbFile.writeAsString('legacy');
      await prefs.setString('llm_config', '{"apiKey":"secret"}');
      await prefs.setString('llm_provider_config_gemini', '{"apiKey":"secret"}');

      await vaultService.wipeVault();
      fakeCipher.clear(vaultService.vaultFile);

      expect(vaultService.vaultFile.existsSync(), isFalse);
      expect(vaultWal.existsSync(), isFalse);
      expect(vaultShm.existsSync(), isFalse);
      expect(vaultService.vaultMetaFile.existsSync(), isFalse);
      expect(vaultService.legacyPlaintextDbFile.existsSync(), isFalse);
      expect(vaultService.hasExistingVault(), isFalse);
      expect(prefs.containsKey('llm_config'), isFalse);
      expect(prefs.containsKey('llm_provider_config_gemini'), isFalse);
    });

    test('binds key to Android Keystore device pepper and fails closed when missing', () async {
      final pepperStore = MemoryVaultDevicePepperStore();
      final boundService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        databaseRekeyer: (db, newKeyHex) =>
            fakeCipher.rekey(vaultService.vaultFile, db, newKeyHex),
        prefs: prefs,
        devicePepperStore: pepperStore,
        kdfIterations: testIterations,
      );

      final createdDb = await boundService.createVault('KeystoreBound!1234');
      await createdDb.close();

      expect(pepperStore.hasPepper, isTrue);
      final meta = await VaultMetadata.readFromFile(boundService.vaultMetaFile);
      expect(meta, isNotNull);
      expect(meta!.keystoreBound, isTrue);

      // Matching pepper + passphrase unlocks cleanly.
      final unlockedDb = await boundService.unlockVault('KeystoreBound!1234');
      addTearDown(unlockedDb.close);

      // Rekey preserves keystoreBound flag.
      await boundService.rekeyVault(
        openDatabase: unlockedDb,
        currentPassphrase: 'KeystoreBound!1234',
        newPassphrase: 'NewKeystorePass!5678',
      );
      final metaAfterRekey =
          await VaultMetadata.readFromFile(boundService.vaultMetaFile);
      expect(metaAfterRekey!.keystoreBound, isTrue);

      // Wrong pepper in keystore fails decryption.
      final wrongPepperStore = MemoryVaultDevicePepperStore(
        initialPepper: Uint8List.fromList(List<int>.filled(32, 0xAB)),
      );
      final wrongPepperService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        prefs: prefs,
        devicePepperStore: wrongPepperStore,
        kdfIterations: testIterations,
      );
      await expectLater(
        wrongPepperService.unlockVault('NewKeystorePass!5678'),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );

      // Missing pepper fails closed with VaultKeystoreUnavailableException.
      final emptyPepperService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        prefs: prefs,
        devicePepperStore: MemoryVaultDevicePepperStore(),
        kdfIterations: testIterations,
      );
      await expectLater(
        emptyPepperService.unlockVault('NewKeystorePass!5678'),
        throwsA(isA<VaultKeystoreUnavailableException>()),
      );

      // No pepper store configured at all also fails closed.
      final unboundService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        prefs: prefs,
        kdfIterations: testIterations,
      );
      await expectLater(
        unboundService.unlockVault('NewKeystorePass!5678'),
        throwsA(isA<VaultKeystoreUnavailableException>()),
      );

      // Wipe deletes stored pepper.
      await boundService.wipeVault();
      expect(pepperStore.hasPepper, isFalse);
    });

    test('enforces persistent exponential backoff on failed unlocks and resets on success', () async {
      var fakeNow = DateTime.utc(2026, 12, 4, 10, 0, 0);
      var openInvocations = 0;

      VaultService makeService() {
        return VaultService(
          tempDir.path,
          databaseOpener: (file, keyHex) {
            openInvocations++;
            return fakeCipher.open(file, keyHex);
          },
          prefs: prefs,
          kdfIterations: testIterations,
          nowProvider: () => fakeNow,
        );
      }

      final service = makeService();
      final created = await service.createVault('BackoffPass!1234');
      await created.close();
      openInvocations = 0;

      // Failures 1 & 2 -> no delay.
      await expectLater(
        service.unlockVault('WrongPass!1111'),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
      expect(service.failedUnlockAttempts, 1);
      expect(service.getRemainingBackoff(), Duration.zero);

      await expectLater(
        service.unlockVault('WrongPass!2222'),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
      expect(service.failedUnlockAttempts, 2);
      expect(service.getRemainingBackoff(), Duration.zero);

      // Failure 3 -> 2s backoff.
      await expectLater(
        service.unlockVault('WrongPass!3333'),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
      expect(service.failedUnlockAttempts, 3);
      expect(service.getRemainingBackoff(), const Duration(seconds: 2));

      // Attempt during lockout throws VaultLockedOutException BEFORE DB/KDF.
      final callsBeforeLockout = openInvocations;
      await expectLater(
        service.unlockVault('BackoffPass!1234'),
        throwsA(isA<VaultLockedOutException>()),
      );
      expect(openInvocations, callsBeforeLockout);

      // Persists across app restart (new VaultService sharing same prefs).
      final restartedService = makeService();
      expect(restartedService.failedUnlockAttempts, 3);
      expect(
        restartedService.getRemainingBackoff(),
        const Duration(seconds: 2),
      );

      // Walk full schedule: 5s -> 15s -> 30s -> 60s -> 60s cap.
      const expectedSteps = <int>[5, 15, 30, 60, 60];
      var waitBeforeNext = 2;
      for (final expectedSeconds in expectedSteps) {
        fakeNow = fakeNow.add(Duration(seconds: waitBeforeNext));
        expect(restartedService.getRemainingBackoff(), Duration.zero);
        await expectLater(
          restartedService.unlockVault('WrongPass!9999'),
          throwsA(isA<InvalidVaultPassphraseException>()),
        );
        expect(
          restartedService.getRemainingBackoff(),
          Duration(seconds: expectedSeconds),
        );
        waitBeforeNext = expectedSeconds;
      }

      // Advance past 60s lockout, unlock with valid passphrase -> resets to 0!
      fakeNow = fakeNow.add(const Duration(seconds: 60));
      final unlocked = await restartedService.unlockVault('BackoffPass!1234');
      await unlocked.close();

      expect(restartedService.failedUnlockAttempts, 0);
      expect(restartedService.getRemainingBackoff(), Duration.zero);
      expect(
        prefs.containsKey(VaultUnlockThrottle.failedAttemptsPrefsKey),
        isFalse,
      );
      expect(
        prefs.containsKey(VaultUnlockThrottle.backoffUntilMsPrefsKey),
        isFalse,
      );
    });

    test('monotonic backoff guard resists wall-clock jumps while in-process', () async {
      var wallNow = DateTime.utc(2026, 12, 4, 10, 0, 0);
      var monotonic = Duration.zero;
      final service = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        prefs: prefs,
        kdfIterations: testIterations,
        nowProvider: () => wallNow,
        monotonicElapsedProvider: () => monotonic,
      );

      final created = await service.createVault('MonotonicGuard!12');
      await created.close();

      for (var i = 0; i < 3; i++) {
        await expectLater(
          service.unlockVault('WrongPass!$i$i$i$i'),
          throwsA(isA<InvalidVaultPassphraseException>()),
        );
      }
      expect(service.getRemainingBackoff(), const Duration(seconds: 2));

      // Jumping wall clock forward by 1 hour MUST NOT bypass monotonic guard.
      wallNow = wallNow.add(const Duration(hours: 1));
      expect(service.getRemainingBackoff(), const Duration(seconds: 2));
      await expectLater(
        service.unlockVault('MonotonicGuard!12'),
        throwsA(isA<VaultLockedOutException>()),
      );

      // Advancing monotonic clock by 2s clears lockout.
      monotonic += const Duration(seconds: 2);
      expect(service.getRemainingBackoff(), Duration.zero);
      final unlocked = await service.unlockVault('MonotonicGuard!12');
      await unlocked.close();
    });

    test('protects orphaned vault.sqlite from automatic deletion and securely overwrites files', () async {
      // Seed an orphaned vault.sqlite without vault_meta.json.
      await vaultService.vaultFile.writeAsString('precious-encrypted-vault-bytes');
      await vaultService.legacyPlaintextDbFile.writeAsString('legacy-secret-db');

      expect(vaultService.hasExistingVault(), isFalse);
      expect(vaultService.hasOrphanedVaultFile(), isTrue);

      // createVault MUST refuse to overwrite and leave both files intact.
      await expectLater(
        vaultService.createVault('FreshVaultPass!123'),
        throwsA(isA<OrphanedVaultException>()),
      );
      expect(vaultService.vaultFile.existsSync(), isTrue);
      expect(
        await vaultService.vaultFile.readAsString(),
        'precious-encrypted-vault-bytes',
      );
      expect(vaultService.legacyPlaintextDbFile.existsSync(), isTrue);

      // unlockVault also surfaces OrphanedVaultException instead of generic missing.
      await expectLater(
        vaultService.unlockVault('FreshVaultPass!123'),
        throwsA(isA<OrphanedVaultException>()),
      );

      // Verify zeroOverwriteFile overwrites every byte in place with 0x00.
      final overwriteTarget = File(p.join(tempDir.path, 'secret_to_zero.bin'));
      await overwriteTarget.writeAsBytes(utf8.encode('SUPER_SECRET_PAYLOAD_12345'));
      final originalLength = await overwriteTarget.length();
      await VaultService.zeroOverwriteFile(overwriteTarget);
      final afterBytes = await overwriteTarget.readAsBytes();
      expect(afterBytes, hasLength(originalLength));
      expect(afterBytes, everyElement(equals(0)));

      // Explicit allowOverwriteOrphan=true allows creating a fresh vault.
      final db = await vaultService.createVault(
        'FreshVaultPass!123',
        allowOverwriteOrphan: true,
      );
      addTearDown(db.close);
      expect(vaultService.hasExistingVault(), isTrue);
      expect(vaultService.hasOrphanedVaultFile(), isFalse);
      expect(vaultService.legacyPlaintextDbFile.existsSync(), isFalse);
    });

    test('atomic rekey preserves old metadata on failure and recovers from crash via .pending', () async {
      // 1. Failure during PRAGMA rekey cleans up .pending and preserves old metadata.
      final crashTestService = VaultService(
        tempDir.path,
        databaseOpener: fakeCipher.open,
        databaseRekeyer: (db, newKeyHex) async {
          expect(
            File(p.join(tempDir.path, '${VaultMetadata.defaultFileName}.pending'))
                .existsSync(),
            isTrue,
            reason: 'vault_meta.json.pending must be written BEFORE PRAGMA rekey',
          );
          throw StateError('Simulated disk error during PRAGMA rekey');
        },
        prefs: prefs,
        kdfIterations: testIterations,
      );

      final openDb = await crashTestService.createVault('InitialPass!1234');
      addTearDown(openDb.close);
      final metaBefore =
          await VaultMetadata.readFromFile(crashTestService.vaultMetaFile);

      await expectLater(
        crashTestService.rekeyVault(
          openDatabase: openDb,
          currentPassphrase: 'InitialPass!1234',
          newPassphrase: 'NewPassphrase!5678',
        ),
        throwsA(isA<StateError>()),
      );
      expect(crashTestService.pendingVaultMetaFile.existsSync(), isFalse);
      expect(
        await VaultMetadata.readFromFile(crashTestService.vaultMetaFile),
        equals(metaBefore),
      );
      final stillOldDb = await crashTestService.unlockVault('InitialPass!1234');
      await stillOldDb.close();

      // 2. Simulate crash AFTER PRAGMA rekey completed, BEFORE .pending promoted.
      final pendingMeta = VaultMetadata.create(
        iterations: testIterations,
      ).copyWith(createdAt: metaBefore!.createdAt);
      final newKeyHex = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: 'RecoveredPass!9999',
        salt: pendingMeta.saltBytes,
        iterations: pendingMeta.iterations,
      );
      await pendingMeta.writeAtomically(crashTestService.pendingVaultMetaFile);
      await fakeCipher.rekey(crashTestService.vaultFile, openDb, newKeyHex);

      // Unlocking with the new passphrase automatically falls back to .pending
      // and promotes it to vault_meta.json!
      expect(crashTestService.hasExistingVault(), isTrue);
      final recoveredDb =
          await crashTestService.unlockVault('RecoveredPass!9999');
      await recoveredDb.close();

      expect(crashTestService.pendingVaultMetaFile.existsSync(), isFalse);
      final promotedMeta =
          await VaultMetadata.readFromFile(crashTestService.vaultMetaFile);
      expect(promotedMeta, equals(pendingMeta));

      // 3. Stale .pending (crash before PRAGMA rekey) is cleaned up when current succeeds.
      final stalePending = VaultMetadata.create(iterations: testIterations);
      await stalePending.writeAtomically(crashTestService.pendingVaultMetaFile);
      final cleanUnlock =
          await crashTestService.unlockVault('RecoveredPass!9999');
      await cleanUnlock.close();
      expect(crashTestService.pendingVaultMetaFile.existsSync(), isFalse);
    });

    test('R24: matchesCurrentPassphrase verifies without incrementing backoff',
        () async {
      const vaultPass = 'VaultPrimary!Pass99';
      final db = await vaultService.createVault(vaultPass);
      addTearDown(db.close);

      expect(await vaultService.matchesCurrentPassphrase(vaultPass), isTrue);
      expect(
        await vaultService.matchesCurrentPassphrase('DifferentBackup!Pass88'),
        isFalse,
      );
      expect(await vaultService.matchesCurrentPassphrase(''), isFalse);

      // Must never affect unlock throttling counters.
      expect(vaultService.getRemainingBackoff(), Duration.zero);
    });
  });

  group('AppDatabase SQLCipher guards & helpers', () {
    test('AppDatabase.encrypted rejects malformed non-64-hex keys', () {
      final dummyFile = File(p.join(Directory.systemTemp.path, 'dummy_vault.sqlite'));

      const malformedKeys = <String>[
        '',
        'abcd',
        // 63 hex chars
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde',
        // 65 hex chars
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0',
        // Non-hex chars of length 64
        'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz',
        // SQL injection attempt
        "'; DROP TABLE characters; --0123456789abcdef0123456789abcdef0123",
      ];

      for (final badKey in malformedKeys) {
        expect(AppDatabase.isValidRawKeyHex(badKey), isFalse);
        expect(
          () => AppDatabase.encrypted(dummyFile, badKey),
          throwsA(isA<ArgumentError>()),
        );
      }

      const validKey =
          '0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF';
      expect(AppDatabase.isValidRawKeyHex(validKey), isTrue);
    });

    test('rekeyEncryptedDatabase rejects malformed keys and checkpointWal works', () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      expect(await db.readCipherVersion(), isNull);
      await db.checkpointWal();

      await expectLater(
        db.rekeyEncryptedDatabase('not-a-valid-hex-key'),
        throwsA(isA<ArgumentError>()),
      );
    });
  });

  group('VaultAutoLockTimeout', () {
    test('serializes, deserializes, and maps durations cleanly', () {
      expect(VaultAutoLockTimeout.immediate.duration, Duration.zero);
      expect(
        VaultAutoLockTimeout.oneMinute.duration,
        const Duration(minutes: 1),
      );
      expect(
        VaultAutoLockTimeout.fiveMinutes.duration,
        const Duration(minutes: 5),
      );
      expect(
        VaultAutoLockTimeout.fifteenMinutes.duration,
        const Duration(minutes: 15),
      );
      expect(VaultAutoLockTimeout.never.duration, isNull);

      for (final timeout in VaultAutoLockTimeout.values) {
        expect(
          VaultAutoLockTimeout.fromStorageValue(timeout.toStorageValue()),
          equals(timeout),
        );
        expect(
          VaultAutoLockTimeout.fromStorageValue(timeout.name),
          equals(timeout),
        );
      }

      expect(
        VaultAutoLockTimeout.fromStorageValue('unknown_value'),
        VaultAutoLockTimeout.fiveMinutes,
      );
    });
  });
}

class _BrokenPepperStore implements VaultDevicePepperStore {
  final bool returnEmptyOnCreate;
  final bool corruptReadBack;
  bool deletedCalled = false;
  Uint8List? _stored;

  _BrokenPepperStore({
    this.returnEmptyOnCreate = false,
    this.corruptReadBack = false,
  });

  @override
  Future<Uint8List?> readPepper() async {
    if (_stored == null) return null;
    if (corruptReadBack) {
      final mutated = Uint8List.fromList(_stored!);
      mutated[0] ^= 0xff;
      return mutated;
    }
    return Uint8List.fromList(_stored!);
  }

  @override
  Future<Uint8List> getOrCreatePepper() async {
    if (returnEmptyOnCreate) return Uint8List(0);
    _stored = VaultKeyDerivation.generateSalt(32);
    return Uint8List.fromList(_stored!);
  }

  @override
  Future<void> deletePepper() async {
    deletedCalled = true;
    _stored = null;
  }
}
