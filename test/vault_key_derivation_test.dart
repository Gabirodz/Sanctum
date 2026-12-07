import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/android_security_channel.dart';
import 'package:native_tavern/core/security/vault_device_pepper.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_metadata.dart';
import 'package:path/path.dart' as p;

void main() {
  group('VaultKeyDerivation', () {
    test('exposes hardened OWASP PBKDF2-HMAC-SHA256 baseline defaults', () {
      expect(VaultKeyDerivation.defaultSaltLength, 32);
      expect(VaultKeyDerivation.defaultKeyLength, 32);
      expect(VaultKeyDerivation.defaultIterations, 600000);
      expect(VaultKeyDerivation.minPassphraseLength, 12);
    });

    test('matches standard PBKDF2-HMAC-SHA256 known test vectors (1, 2, 4096 iterations)', () {
      final salt = Uint8List.fromList(utf8.encode('salt'));

      // Vector 1: P="password", S="salt", c=1, dkLen=32
      final dk1 = VaultKeyDerivation.deriveRawKeyBytes(
        passphrase: 'password',
        salt: salt,
        iterations: 1,
        keyLength: 32,
      );
      const expected1 =
          '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b';
      expect(VaultKeyDerivation.bytesToHex(dk1), expected1);

      // Independent cross-check for c=1: PBKDF2(P, S, 1, 32) == HMAC-SHA256(P, S || INT(1))
      final hmacDigest = crypto.Hmac(crypto.sha256, utf8.encode('password'))
          .convert(<int>[...utf8.encode('salt'), 0, 0, 0, 1]);
      expect(hmacDigest.toString(), expected1);

      // Vector 2: P="password", S="salt", c=2, dkLen=32
      final dk2 = VaultKeyDerivation.deriveRawKeyBytes(
        passphrase: 'password',
        salt: salt,
        iterations: 2,
        keyLength: 32,
      );
      expect(
        VaultKeyDerivation.bytesToHex(dk2),
        'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43',
      );

      // Vector 3: P="password", S="salt", c=4096, dkLen=32
      final dk4096 = VaultKeyDerivation.deriveRawKeyBytes(
        passphrase: 'password',
        salt: salt,
        iterations: 4096,
        keyLength: 32,
      );
      expect(
        VaultKeyDerivation.bytesToHex(dk4096),
        'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a',
      );

      // Vector 4: multi-block output (dkLen=40 > 32)
      final longSalt = Uint8List.fromList(
        utf8.encode('saltSALTsaltSALTsaltSALTsaltSALTsalt'),
      );
      final dkMultiBlock = VaultKeyDerivation.deriveRawKeyBytes(
        passphrase: 'passwordPASSWORDpassword',
        salt: longSalt,
        iterations: 4096,
        keyLength: 40,
      );
      expect(
        VaultKeyDerivation.bytesToHex(dkMultiBlock),
        '348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1'
        'c635518c7dac47e9',
      );
    });

    test('deriveRawKeyHexAsync matches synchronous derivation in background Isolate', () async {
      final salt = Uint8List.fromList(utf8.encode('nativetavern-salt-01'));

      final syncBytes = VaultKeyDerivation.deriveRawKeyBytes(
        passphrase: 'correct horse battery staple',
        salt: salt,
        iterations: 1000,
      );
      final expectedHex = VaultKeyDerivation.bytesToHex(syncBytes);

      final asyncHex1 = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: 'correct horse battery staple',
        salt: salt,
        iterations: 1000,
      );
      final asyncHex2 = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: 'correct horse battery staple',
        salt: salt,
        iterations: 1000,
      );

      expect(asyncHex1, hasLength(64));
      expect(asyncHex1, equals(expectedHex));
      expect(asyncHex2, equals(asyncHex1));
      expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(asyncHex1), isTrue);
    });

    test('different salts produce different derived keys', () async {
      final saltA = VaultKeyDerivation.generateSalt();
      final saltB = VaultKeyDerivation.generateSalt();

      expect(saltA, hasLength(VaultKeyDerivation.defaultSaltLength));
      expect(saltB, hasLength(VaultKeyDerivation.defaultSaltLength));
      expect(
        VaultKeyDerivation.bytesToHex(saltA),
        isNot(equals(VaultKeyDerivation.bytesToHex(saltB))),
      );

      final keyA = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: 'SamePassphrase!123',
        salt: saltA,
        iterations: 500,
      );
      final keyB = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: 'SamePassphrase!123',
        salt: saltB,
        iterations: 500,
      );

      expect(keyA, isNot(equals(keyB)));
    });

    test('zeroFill clears all bytes in place', () {
      final sensitive = Uint8List.fromList(<int>[1, 42, 127, 255, 99, 7]);
      VaultKeyDerivation.zeroFill(sensitive);
      expect(sensitive, everyElement(equals(0)));
    });

    test('bytesToHex and hexToBytes round-trip and reject malformed hex', () {
      final original = Uint8List.fromList(<int>[0x00, 0x0f, 0x10, 0xab, 0xff]);
      final hex = VaultKeyDerivation.bytesToHex(original);
      expect(hex, '000f10abff');
      expect(VaultKeyDerivation.hexToBytes(hex), equals(original));
      expect(VaultKeyDerivation.hexToBytes(hex.toUpperCase()), equals(original));

      expect(
        () => VaultKeyDerivation.hexToBytes('abc'),
        throwsA(isA<FormatException>()),
      );
      expect(
        () => VaultKeyDerivation.hexToBytes('zzzz'),
        throwsA(isA<FormatException>()),
      );
    });

    test('devicePepper binds key derivation over utf8(passphrase) || 0x00 || pepper', () async {
      final salt = Uint8List.fromList(utf8.encode('nativetavern-pepper-salt'));
      final pepperA = Uint8List.fromList(List<int>.generate(32, (i) => i + 1));
      final pepperB = Uint8List.fromList(List<int>.generate(32, (i) => 255 - i));
      final pepperACopy = Uint8List.fromList(pepperA);

      // Null and empty pepper produce identical output to unpeppered derivation.
      final noPepperHex = VaultKeyDerivation.deriveRawKeyHex(
        passphrase: 'MyStr0ng!VaultPass',
        salt: salt,
        iterations: 10,
      );
      final emptyPepperHex = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: 'MyStr0ng!VaultPass',
        salt: salt,
        iterations: 10,
        devicePepper: Uint8List(0),
      );
      expect(emptyPepperHex, equals(noPepperHex));

      // Non-empty pepper matches exact PBKDF2(passphrase || 0x00 || pepper, salt, 1, 32).
      final pepperedC1 = VaultKeyDerivation.deriveRawKeyHex(
        passphrase: 'password',
        salt: salt,
        iterations: 1,
        devicePepper: pepperA,
      );
      final expectedC1 = crypto.Hmac(
        crypto.sha256,
        <int>[...utf8.encode('password'), 0x00, ...pepperA],
      ).convert(<int>[...salt, 0, 0, 0, 1]).toString();
      expect(pepperedC1, equals(expectedC1));

      // Sync and async match and differ from unpeppered & different-pepper keys.
      final syncA = VaultKeyDerivation.deriveRawKeyHex(
        passphrase: 'MyStr0ng!VaultPass',
        salt: salt,
        iterations: 500,
        devicePepper: pepperA,
      );
      final asyncA = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: 'MyStr0ng!VaultPass',
        salt: salt,
        iterations: 500,
        devicePepper: pepperA,
      );
      final asyncB = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: 'MyStr0ng!VaultPass',
        salt: salt,
        iterations: 500,
        devicePepper: pepperB,
      );

      expect(asyncA, equals(syncA));
      expect(asyncA, isNot(equals(noPepperHex)));
      expect(asyncA, isNot(equals(asyncB)));

      // Caller's pepper buffer must not be mutated in place.
      expect(pepperA, equals(pepperACopy));
    });

    test('evaluates passphrase validation and strength tiers', () {
      // Rejects empty and anything shorter than 12 characters.
      expect(VaultKeyDerivation.isValidPassphrase(''), isFalse);
      expect(VaultKeyDerivation.isValidPassphrase('1234567'), isFalse);
      expect(VaultKeyDerivation.isValidPassphrase('12345678'), isFalse);
      expect(VaultKeyDerivation.isValidPassphrase('Abcdef1234!'), isFalse);

      // Rejects >= 12 character passphrases that evaluate as weak.
      expect(VaultKeyDerivation.isValidPassphrase('aaaaaaaaaaaa'), isFalse);
      expect(VaultKeyDerivation.isValidPassphrase('abcdefghijkl'), isFalse);
      expect(VaultKeyDerivation.isValidPassphrase('123456789012'), isFalse);
      expect(VaultKeyDerivation.isValidPassphrase('abababababab'), isFalse);
      expect(
        VaultKeyDerivation.validatePassphrase('abcdefghijkl'),
        contains('weak'),
      );

      // Accepts >= 12 characters with fair or strong strength.
      expect(VaultKeyDerivation.isValidPassphrase('blue7orange2x'), isTrue);
      expect(VaultKeyDerivation.isValidPassphrase('MyPassphrase1'), isTrue);
      expect(VaultKeyDerivation.isValidPassphrase('MyStr0ng!VaultPass'), isTrue);
      expect(
        VaultKeyDerivation.isValidPassphrase('correct horse battery staple'),
        isTrue,
      );

      expect(
        VaultKeyDerivation.evaluateStrength('short'),
        PassphraseStrength.weak,
      );
      expect(
        VaultKeyDerivation.evaluateStrength('aaaaaaaaaaaa'),
        PassphraseStrength.weak,
      );
      expect(
        VaultKeyDerivation.evaluateStrength('abcdefghijkl'),
        PassphraseStrength.weak,
      );
      expect(
        VaultKeyDerivation.evaluateStrength('blue7orange2x'),
        PassphraseStrength.fair,
      );

      // V-13: class variety alone must not make trivial passphrases valid.
      for (final trivial in <String>[
        'password1234',
        'Password1234!',
        'P@ssw0rd!2024',
        'p4ssw0rd2024',
        'Qwerty!2024',
        'abcdefgh1234',
        'letmein12345',
        'Admin!Admin!1',
        'passwordpassword',
      ]) {
        expect(
          VaultKeyDerivation.evaluateStrength(trivial),
          PassphraseStrength.weak,
          reason: trivial,
        );
        expect(VaultKeyDerivation.isValidPassphrase(trivial), isFalse,
            reason: trivial);
      }
      expect(
        VaultKeyDerivation.evaluateStrength('MyStr0ng!VaultPass'),
        PassphraseStrength.strong,
      );
      expect(
        VaultKeyDerivation.evaluateStrength('correct horse battery staple'),
        PassphraseStrength.strong,
      );
    });
  });

  group('VaultMetadata', () {
    late Directory tempDir;

    setUp(() async {
      tempDir = await Directory.systemTemp.createTemp('vault_metadata_test_');
    });

    tearDown(() async {
      if (tempDir.existsSync()) {
        await tempDir.delete(recursive: true);
      }
    });

    test('atomic write and read round-trip preserves fields without storing secrets', () async {
      final salt = VaultKeyDerivation.generateSalt();
      final createdAt = DateTime.utc(2026, 5, 1, 12, 30, 0);
      final meta = VaultMetadata.create(
        salt: salt,
        iterations: 600000,
        now: createdAt,
        keystoreBound: true,
      );

      final metaFile = File(p.join(tempDir.path, 'nested', VaultMetadata.defaultFileName));
      await meta.writeAtomically(metaFile);

      // Temp file must not remain after atomic rename.
      expect(File('${metaFile.path}.tmp').existsSync(), isFalse);
      expect(metaFile.existsSync(), isTrue);

      // Verify serialized JSON contains only non-secret metadata keys.
      final rawJson = jsonDecode(await metaFile.readAsString()) as Map<String, dynamic>;
      expect(
        rawJson.keys.toSet(),
        equals(<String>{
          'schemaVersion',
          'kdf',
          'iterations',
          'saltHex',
          'createdAt',
          'updatedAt',
          'keystoreBound',
        }),
      );
      expect(rawJson['keystoreBound'], isTrue);

      final loaded = await VaultMetadata.readFromFile(metaFile);
      expect(loaded, isNotNull);
      expect(loaded, equals(meta));
      expect(loaded!.schemaVersion, VaultMetadata.currentSchemaVersion);
      expect(loaded.kdf, VaultMetadata.defaultKdf);
      expect(loaded.iterations, 600000);
      expect(loaded.keystoreBound, isTrue);
      expect(loaded.saltBytes, equals(salt));

      // Overwriting an existing file atomically must also succeed cleanly.
      final updated = loaded.copyWith(
        iterations: 650000,
        keystoreBound: false,
        updatedAt: DateTime.utc(2026, 5, 2, 8, 0, 0),
      );
      await updated.writeAtomically(metaFile);

      final reloaded = await VaultMetadata.readFromFile(metaFile);
      expect(reloaded, equals(updated));
      expect(reloaded!.keystoreBound, isFalse);
      expect(File('${metaFile.path}.tmp').existsSync(), isFalse);
    });

    test('fromJson defaults keystoreBound to false for legacy metadata files', () {
      final legacyJson = <String, dynamic>{
        'schemaVersion': 1,
        'kdf': VaultMetadata.defaultKdf,
        'iterations': 310000,
        'saltHex': '0123456789abcdef0123456789abcdef',
        'createdAt': '2026-05-01T12:30:00.000Z',
        'updatedAt': '2026-05-01T12:30:00.000Z',
      };
      final parsed = VaultMetadata.fromJson(legacyJson);
      expect(parsed.keystoreBound, isFalse);

      expect(
        () => VaultMetadata.fromJson(<String, dynamic>{
          ...legacyJson,
          'keystoreBound': 'yes',
        }),
        throwsA(isA<FormatException>()),
      );
    });

    test('readFromFile returns null when missing and throws on corrupted JSON', () async {
      final missingFile = File(p.join(tempDir.path, 'does_not_exist.json'));
      expect(await VaultMetadata.readFromFile(missingFile), isNull);

      final badFile = File(p.join(tempDir.path, 'corrupted.json'));
      await badFile.writeAsString('{"schemaVersion": 999, "kdf": "unknown"}');
      expect(
        () => VaultMetadata.readFromFile(badFile),
        throwsA(isA<FormatException>()),
      );
    });
  });

  group('VaultDevicePepperStore', () {
    test('MemoryVaultDevicePepperStore generates defensive copies and deletes cleanly', () async {
      final store = MemoryVaultDevicePepperStore();
      expect(store.hasPepper, isFalse);
      expect(await store.readPepper(), isNull);

      final created = await store.getOrCreatePepper();
      expect(created, hasLength(SecureStorageVaultDevicePepperStore.pepperLength));
      expect(store.hasPepper, isTrue);

      // Zeroing returned copy must not corrupt stored pepper.
      final expectedHex = VaultKeyDerivation.bytesToHex(created);
      VaultKeyDerivation.zeroFill(created);
      final readAgain = await store.readPepper();
      expect(readAgain, isNotNull);
      expect(VaultKeyDerivation.bytesToHex(readAgain!), equals(expectedHex));

      await store.deletePepper();
      expect(store.hasPepper, isFalse);
      expect(await store.readPepper(), isNull);
    });

    test('SecureStorageVaultDevicePepperStore gracefully disables on non-Android', () async {
      final disabledStore = SecureStorageVaultDevicePepperStore(enabled: false);
      expect(await disabledStore.readPepper(), isNull);
      expect(await disabledStore.getOrCreatePepper(), isEmpty);
      await disabledStore.deletePepper();
    });
  });

  group('AndroidSecurityChannel', () {
    TestWidgetsFlutterBinding.ensureInitialized();

    const channel = MethodChannel(AndroidSecurityChannel.channelName);

    tearDown(() {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    });

    test('returns false cleanly when native plugin is missing', () async {
      const securityChannel = AndroidSecurityChannel();
      expect(await securityChannel.setFlagSecure(true), isFalse);
    });

    test('forwards enabled flag and catches PlatformException safely', () async {
      bool? capturedEnabled;
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        expect(call.method, AndroidSecurityChannel.setFlagSecureMethod);
        final args = call.arguments as Map<Object?, Object?>;
        capturedEnabled = args['enabled'] as bool?;
        return true;
      });

      const securityChannel = AndroidSecurityChannel();
      expect(await securityChannel.setFlagSecure(true), isTrue);
      expect(capturedEnabled, isTrue);

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, (MethodCall call) async {
        throw PlatformException(code: 'UNAVAILABLE', message: 'No activity');
      });

      expect(await securityChannel.setFlagSecure(false), isFalse);
    });
  });
}
