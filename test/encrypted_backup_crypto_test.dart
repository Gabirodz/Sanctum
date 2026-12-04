import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';

void main() {
  group('EncryptedBackupCrypto', () {
    const testIterations = EncryptedBackupCrypto.minIterations;

    final samplePayload = <String, dynamic>{
      'version': 23,
      'exportedAt': '2026-12-04T08:00:00Z',
      'characters': <Map<String, dynamic>>[
        <String, dynamic>{
          'id': 'char-1',
          'name': 'Aria ✨',
          'description': 'A confidential roleplay character card.',
          'isFavorite': true,
        },
      ],
      'messagesCount': 42,
    };

    test('encrypts and decrypts JSON payload round-trip with valid envelope structure', () async {
      final envelopeJson = await EncryptedBackupCrypto.encryptJsonPayload(
        samplePayload,
        'CorrectBackupPass!2026',
        iterations: testIterations,
      );

      expect(
        EncryptedBackupCrypto.isEncryptedBackupEnvelope(envelopeJson),
        isTrue,
      );

      // Plaintext secrets must not appear in the ciphertext envelope.
      expect(envelopeJson, isNot(contains('confidential roleplay')));
      expect(envelopeJson, isNot(contains('Aria')));

      final envelopeMap = jsonDecode(envelopeJson) as Map<String, dynamic>;
      expect(envelopeMap['format'], EncryptedBackupCrypto.envelopeFormat);
      expect(envelopeMap['version'], EncryptedBackupCrypto.currentVersion);
      expect(envelopeMap['kdf'], EncryptedBackupCrypto.kdfAlgorithm);
      expect(envelopeMap['iterations'], testIterations);
      expect(
        base64Decode(envelopeMap['salt'] as String),
        hasLength(EncryptedBackupCrypto.saltLength),
      );
      expect(
        base64Decode(envelopeMap['nonce'] as String),
        hasLength(EncryptedBackupCrypto.nonceLength),
      );
      expect(
        base64Decode(envelopeMap['ciphertext'] as String).length,
        greaterThan(EncryptedBackupCrypto.authTagLength),
      );

      final decrypted = await EncryptedBackupCrypto.decryptJsonPayload(
        envelopeJson,
        'CorrectBackupPass!2026',
      );
      expect(decrypted, equals(samplePayload));
    });

    test('produces distinct salt, nonce, and ciphertext on repeated encryptions', () async {
      final first = await EncryptedBackupCrypto.encryptJsonPayload(
        samplePayload,
        'SamePassphrase!123',
        iterations: testIterations,
      );
      final second = await EncryptedBackupCrypto.encryptJsonPayload(
        samplePayload,
        'SamePassphrase!123',
        iterations: testIterations,
      );

      final firstMap = jsonDecode(first) as Map<String, dynamic>;
      final secondMap = jsonDecode(second) as Map<String, dynamic>;
      expect(firstMap['salt'], isNot(equals(secondMap['salt'])));
      expect(firstMap['nonce'], isNot(equals(secondMap['nonce'])));
      expect(firstMap['ciphertext'], isNot(equals(secondMap['ciphertext'])));
    });

    test('fails authentication on wrong passphrase', () async {
      final envelopeJson = await EncryptedBackupCrypto.encryptJsonPayload(
        samplePayload,
        'RightPassphrase!123',
        iterations: testIterations,
      );

      await expectLater(
        EncryptedBackupCrypto.decryptJsonPayload(
          envelopeJson,
          'WrongPassphrase!123',
        ),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
    });

    test('fails authentication when ciphertext, nonce, salt, or iterations are tampered', () async {
      final envelopeJson = await EncryptedBackupCrypto.encryptJsonPayload(
        samplePayload,
        'TamperCheckPass!123',
        iterations: testIterations,
      );
      final original = jsonDecode(envelopeJson) as Map<String, dynamic>;

      // Tamper a byte in ciphertext (covers both payload and GCM auth tag).
      final tamperedCipherMap = Map<String, dynamic>.from(original);
      final cipherBytes =
          Uint8List.fromList(base64Decode(original['ciphertext'] as String));
      cipherBytes[cipherBytes.length - 1] ^= 0x01;
      tamperedCipherMap['ciphertext'] = base64Encode(cipherBytes);
      await expectLater(
        EncryptedBackupCrypto.decryptJsonPayload(
          jsonEncode(tamperedCipherMap),
          'TamperCheckPass!123',
        ),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );

      // Tamper a byte in nonce.
      final tamperedNonceMap = Map<String, dynamic>.from(original);
      final nonceBytes =
          Uint8List.fromList(base64Decode(original['nonce'] as String));
      nonceBytes[0] ^= 0x80;
      tamperedNonceMap['nonce'] = base64Encode(nonceBytes);
      await expectLater(
        EncryptedBackupCrypto.decryptJsonPayload(
          jsonEncode(tamperedNonceMap),
          'TamperCheckPass!123',
        ),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );

      // Tamper a byte in salt.
      final tamperedSaltMap = Map<String, dynamic>.from(original);
      final saltBytes =
          Uint8List.fromList(base64Decode(original['salt'] as String));
      saltBytes[0] ^= 0x40;
      tamperedSaltMap['salt'] = base64Encode(saltBytes);
      await expectLater(
        EncryptedBackupCrypto.decryptJsonPayload(
          jsonEncode(tamperedSaltMap),
          'TamperCheckPass!123',
        ),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );

      // Tamper iterations in header.
      final tamperedIterationsMap = Map<String, dynamic>.from(original)
        ..['iterations'] = testIterations + 1;
      await expectLater(
        EncryptedBackupCrypto.decryptJsonPayload(
          jsonEncode(tamperedIterationsMap),
          'TamperCheckPass!123',
        ),
        throwsA(isA<InvalidVaultPassphraseException>()),
      );
    });

    test('throws FormatException on malformed or unsupported envelopes', () async {
      await expectLater(
        EncryptedBackupCrypto.decryptJsonPayload('not json', 'pass1234'),
        throwsA(isA<FormatException>()),
      );

      await expectLater(
        EncryptedBackupCrypto.decryptJsonPayload(
          jsonEncode(<String, dynamic>{'format': 'other', 'version': 1}),
          'pass1234',
        ),
        throwsA(isA<FormatException>()),
      );

      // Invalid nonce length (4 bytes instead of 12).
      await expectLater(
        EncryptedBackupCrypto.decryptJsonPayload(
          jsonEncode(<String, dynamic>{
            'format': EncryptedBackupCrypto.envelopeFormat,
            'version': 1,
            'kdf': EncryptedBackupCrypto.kdfAlgorithm,
            'iterations': EncryptedBackupCrypto.minIterations,
            'salt': base64Encode(Uint8List(32)),
            'nonce': base64Encode(Uint8List(4)),
            'ciphertext': base64Encode(Uint8List(32)),
          }),
          'pass1234',
        ),
        throwsA(isA<FormatException>()),
      );
    });

    test('isEncryptedBackupEnvelope detects encrypted envelopes vs plaintext payloads', () async {
      final envelope = await EncryptedBackupCrypto.encryptJsonPayload(
        samplePayload,
        'DetectMe!12345',
        iterations: testIterations,
      );

      expect(EncryptedBackupCrypto.isEncryptedBackupEnvelope(envelope), isTrue);
      expect(
        EncryptedBackupCrypto.isEncryptedBackupEnvelope('   $envelope  '),
        isTrue,
      );
      expect(
        EncryptedBackupCrypto.isEncryptedBackupEnvelope(
          jsonEncode(samplePayload),
        ),
        isFalse,
      );
      expect(EncryptedBackupCrypto.isEncryptedBackupEnvelope(''), isFalse);
      expect(
        EncryptedBackupCrypto.isEncryptedBackupEnvelope('not-json-at-all'),
        isFalse,
      );
      expect(
        EncryptedBackupCrypto.isEncryptedBackupEnvelope('[1, 2, 3]'),
        isFalse,
      );
    });

    test('clamps KDF iterations on encrypt and decrypt to prevent KDF DoS or downgrade', () async {
      await expectLater(
        EncryptedBackupCrypto.encryptJsonPayload(
          samplePayload,
          'Strong-Backup-Pass-123!',
          iterations: 1,
        ),
        throwsA(isA<ArgumentError>()),
      );
      await expectLater(
        EncryptedBackupCrypto.encryptJsonPayload(
          samplePayload,
          'Strong-Backup-Pass-123!',
          iterations: EncryptedBackupCrypto.maxIterations + 1,
        ),
        throwsA(isA<ArgumentError>()),
      );

      for (final badIterations in <int>[
        0,
        1,
        EncryptedBackupCrypto.minIterations - 1,
        EncryptedBackupCrypto.maxIterations + 1,
        999999999,
      ]) {
        final crafted = jsonEncode(<String, dynamic>{
          'format': EncryptedBackupCrypto.envelopeFormat,
          'version': EncryptedBackupCrypto.currentVersion,
          'kdf': EncryptedBackupCrypto.kdfAlgorithm,
          'iterations': badIterations,
          'salt': base64Encode(Uint8List(32)),
          'nonce': base64Encode(Uint8List(12)),
          'ciphertext': base64Encode(Uint8List(32)),
        });
        await expectLater(
          EncryptedBackupCrypto.decryptJsonPayload(
            crafted,
            'Strong-Backup-Pass-123!',
          ),
          throwsA(isA<FormatException>()),
        );
      }
    });
  });
}
