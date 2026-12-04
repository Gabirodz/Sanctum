import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:archive/archive.dart';
import 'package:drift/drift.dart' show driftRuntimeOptions;
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_device_pepper.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_metadata.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/sqlite_backup_service.dart';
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

    const testIterations = 1000;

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

  group('SqliteBackupService encrypted vault archives', () {
    late Directory tempDir;
    late Directory backupDir;
    late SqliteBackupService service;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('sqlite_vault_backup_');
      backupDir = Directory(p.join(tempDir.path, 'backups'));
      service = SqliteBackupService.forTesting(
        dataPath: p.join(tempDir.path, 'data'),
        backupDir: backupDir.path,
      );
    });

    tearDown(() async {
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    test('backs up and restores vault.sqlite with vault_meta.json and encrypted metadata', () async {
      final vaultFile = await service.getVaultDatabaseFile();
      final metaFile = await service.getVaultMetadataFile();
      await vaultFile.parent.create(recursive: true);
      await vaultFile.writeAsBytes(utf8.encode('encrypted-vault-bytes-v1'));

      final originalMeta = VaultMetadata.create(iterations: 1000);
      await originalMeta.writeAtomically(metaFile);

      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final archiveFile = await service.createBackup(
        customName: 'test_vault_backup',
        database: db,
      );
      expect(archiveFile.existsSync(), isTrue);

      // Inspect zip archive contents.
      final archive = ZipDecoder().decodeBytes(await archiveFile.readAsBytes());
      final fileNames = archive.map((f) => f.name).toSet();
      expect(fileNames, contains('vault.sqlite'));
      expect(fileNames, contains(VaultMetadata.defaultFileName));
      expect(fileNames, contains('metadata.json'));

      final metadataEntry = archive.firstWhere((f) => f.name == 'metadata.json');
      final metadataMap = jsonDecode(
        utf8.decode(metadataEntry.content as List<int>),
      ) as Map<String, dynamic>;
      expect(metadataMap['encrypted'], isTrue);

      // Mutate live files, then restore from backup.
      await vaultFile.writeAsBytes(utf8.encode('overwritten-bytes'));
      await VaultMetadata.create(iterations: 2000).writeAtomically(metaFile);

      await service.restoreBackup(backupFile: archiveFile);

      expect(
        utf8.decode(await vaultFile.readAsBytes()),
        'encrypted-vault-bytes-v1',
      );
      final restoredMeta = await VaultMetadata.readFromFile(metaFile);
      expect(restoredMeta, equals(originalMeta));
    });
  });
}
