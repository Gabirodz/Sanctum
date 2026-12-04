import 'dart:convert';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:pointycastle/export.dart';

/// Self-contained authenticated encryption envelope for NativeTavern JSON and
/// cloud backups using PBKDF2-HMAC-SHA256 + AES-256-GCM.
class EncryptedBackupCrypto {
  EncryptedBackupCrypto._();

  /// Envelope format identifier.
  static const String envelopeFormat = 'nativetavern-encrypted-backup';

  /// Current envelope format version.
  static const int currentVersion = 1;

  /// KDF algorithm identifier persisted in the envelope header.
  static const String kdfAlgorithm = 'pbkdf2-sha256';

  /// Random salt length in bytes (256 bits).
  static const int saltLength = 32;

  /// AES-256-GCM nonce length in bytes (96 bits).
  static const int nonceLength = 12;

  /// AES-256-GCM authentication tag length in bytes (128 bits).
  static const int authTagLength = 16;

  /// AES-256 key length in bytes (256 bits).
  static const int keyLength = 32;

  /// Minimum allowed PBKDF2 iteration count for encrypted backups.
  static const int minIterations = 100000;

  /// Maximum allowed PBKDF2 iteration count to prevent KDF DoS hangs on decrypt.
  static const int maxIterations = 5000000;

  /// Encrypts [payload] into a JSON envelope string using AES-256-GCM with a
  /// key derived from [passphrase] via PBKDF2-HMAC-SHA256 inside a background
  /// [Isolate].
  static Future<String> encryptJsonPayload(
    Map<String, dynamic> payload,
    String passphrase, {
    int iterations = VaultKeyDerivation.defaultIterations,
  }) async {
    if (passphrase.isEmpty) {
      throw ArgumentError.value(
        passphrase,
        'passphrase',
        'Backup passphrase must not be empty.',
      );
    }
    if (iterations < minIterations || iterations > maxIterations) {
      throw ArgumentError.value(
        iterations,
        'iterations',
        'KDF iteration count must be between $minIterations and $maxIterations.',
      );
    }

    final salt = VaultKeyDerivation.generateSalt(saltLength);
    final nonce = VaultKeyDerivation.generateSalt(nonceLength);
    final plaintextBytes = Uint8List.fromList(utf8.encode(jsonEncode(payload)));
    final aad = _buildAad(
      format: envelopeFormat,
      version: currentVersion,
      kdf: kdfAlgorithm,
      iterations: iterations,
    );

    final saltCopy = Uint8List.fromList(salt);
    final nonceCopy = Uint8List.fromList(nonce);
    try {
      final ciphertextWithTag = await Isolate.run<Uint8List>(() {
        final key = VaultKeyDerivation.deriveRawKeyBytes(
          passphrase: passphrase,
          salt: saltCopy,
          iterations: iterations,
          keyLength: keyLength,
        );
        try {
          final cipher = GCMBlockCipher(AESEngine())
            ..init(
              true,
              AEADParameters(
                KeyParameter(key),
                authTagLength * 8,
                nonceCopy,
                aad,
              ),
            );
          return cipher.process(plaintextBytes);
        } finally {
          VaultKeyDerivation.zeroFill(key);
          VaultKeyDerivation.zeroFill(plaintextBytes);
          VaultKeyDerivation.zeroFill(saltCopy);
          VaultKeyDerivation.zeroFill(nonceCopy);
        }
      });

      final envelope = <String, dynamic>{
        'format': envelopeFormat,
        'version': currentVersion,
        'kdf': kdfAlgorithm,
        'iterations': iterations,
        'salt': base64Encode(salt),
        'nonce': base64Encode(nonce),
        'ciphertext': base64Encode(ciphertextWithTag),
      };
      return jsonEncode(envelope);
    } finally {
      VaultKeyDerivation.zeroFill(plaintextBytes);
      VaultKeyDerivation.zeroFill(salt);
      VaultKeyDerivation.zeroFill(nonce);
      VaultKeyDerivation.zeroFill(saltCopy);
      VaultKeyDerivation.zeroFill(nonceCopy);
    }
  }

  /// Decrypts and authenticates an [envelopeJson] produced by
  /// [encryptJsonPayload].
  ///
  /// Throws [FormatException] when the envelope structure or encoding is
  /// invalid, and [InvalidVaultPassphraseException] when decryption or GCM tag
  /// verification fails (wrong passphrase or tampered payload).
  static Future<Map<String, dynamic>> decryptJsonPayload(
    String envelopeJson,
    String passphrase,
  ) async {
    final Object? decoded;
    try {
      decoded = jsonDecode(envelopeJson);
    } catch (error) {
      throw FormatException('Invalid encrypted backup JSON: $error');
    }

    if (decoded is! Map<String, dynamic>) {
      throw const FormatException(
        'Encrypted backup envelope must be a JSON object.',
      );
    }

    final format = decoded['format'];
    if (format is! String || format != envelopeFormat) {
      throw FormatException('Unsupported backup envelope format: $format');
    }

    final version = decoded['version'];
    if (version is! int || version != currentVersion) {
      throw FormatException('Unsupported backup envelope version: $version');
    }

    final kdf = decoded['kdf'];
    if (kdf is! String || kdf != kdfAlgorithm) {
      throw FormatException('Unsupported backup KDF algorithm: $kdf');
    }

    final iterations = decoded['iterations'];
    if (iterations is! int ||
        iterations < minIterations ||
        iterations > maxIterations) {
      throw FormatException(
        'Invalid backup envelope iteration count: $iterations '
        '(must be between $minIterations and $maxIterations).',
      );
    }

    final saltB64 = decoded['salt'];
    final nonceB64 = decoded['nonce'];
    final ciphertextB64 = decoded['ciphertext'];
    if (saltB64 is! String ||
        saltB64.isEmpty ||
        nonceB64 is! String ||
        nonceB64.isEmpty ||
        ciphertextB64 is! String ||
        ciphertextB64.isEmpty) {
      throw const FormatException(
        'Encrypted backup envelope is missing salt, nonce, or ciphertext.',
      );
    }

    final Uint8List saltBytes;
    final Uint8List nonceBytes;
    final Uint8List ciphertextWithTag;
    try {
      saltBytes = Uint8List.fromList(base64Decode(saltB64));
      nonceBytes = Uint8List.fromList(base64Decode(nonceB64));
      ciphertextWithTag = Uint8List.fromList(base64Decode(ciphertextB64));
    } catch (error) {
      throw FormatException('Invalid Base64 in encrypted backup: $error');
    }

    if (saltBytes.isEmpty) {
      throw const FormatException('Encrypted backup salt must not be empty.');
    }
    if (nonceBytes.length != nonceLength) {
      throw FormatException(
        'Invalid AES-GCM nonce length: expected $nonceLength bytes, '
        'got ${nonceBytes.length}.',
      );
    }
    if (ciphertextWithTag.length < authTagLength) {
      throw const FormatException(
        'Encrypted backup ciphertext is truncated and missing its auth tag.',
      );
    }

    if (passphrase.isEmpty) {
      throw const InvalidVaultPassphraseException(
        'Unable to decrypt backup: passphrase is required.',
      );
    }

    final aad = _buildAad(
      format: format,
      version: version,
      kdf: kdf,
      iterations: iterations,
    );

    final Uint8List? plaintextBytes;
    try {
      plaintextBytes = await Isolate.run<Uint8List?>(() {
        final key = VaultKeyDerivation.deriveRawKeyBytes(
          passphrase: passphrase,
          salt: saltBytes,
          iterations: iterations,
          keyLength: keyLength,
        );
        try {
          final cipher = GCMBlockCipher(AESEngine())
            ..init(
              false,
              AEADParameters(
                KeyParameter(key),
                authTagLength * 8,
                nonceBytes,
                aad,
              ),
            );
          return cipher.process(ciphertextWithTag);
        } on InvalidCipherTextException {
          return null;
        } finally {
          VaultKeyDerivation.zeroFill(key);
        }
      });
    } finally {
      VaultKeyDerivation.zeroFill(saltBytes);
      VaultKeyDerivation.zeroFill(nonceBytes);
    }

    if (plaintextBytes == null) {
      throw const InvalidVaultPassphraseException(
        'Unable to decrypt backup: incorrect passphrase or tampered data.',
      );
    }

    try {
      final jsonText = utf8.decode(plaintextBytes);
      final Object? payload = jsonDecode(jsonText);
      if (payload is! Map<String, dynamic>) {
        throw const FormatException(
          'Decrypted backup payload must be a JSON object.',
        );
      }
      return payload;
    } on FormatException {
      rethrow;
    } finally {
      VaultKeyDerivation.zeroFill(plaintextBytes);
    }
  }

  /// Returns `true` when [raw] appears to be a NativeTavern encrypted backup
  /// JSON envelope. Never throws on arbitrary or malformed strings.
  static bool isEncryptedBackupEnvelope(String raw) {
    final trimmed = raw.trimLeft();
    if (!trimmed.startsWith('{')) {
      return false;
    }
    try {
      final decoded = jsonDecode(trimmed);
      if (decoded is! Map<String, dynamic>) {
        return false;
      }
      return decoded['format'] == envelopeFormat &&
          decoded['version'] is int &&
          decoded['kdf'] is String &&
          decoded['iterations'] is int &&
          decoded['salt'] is String &&
          decoded['nonce'] is String &&
          decoded['ciphertext'] is String;
    } catch (_) {
      return false;
    }
  }

  static Uint8List _buildAad({
    required String format,
    required int version,
    required String kdf,
    required int iterations,
  }) {
    return Uint8List.fromList(utf8.encode('$format:$version:$kdf:$iterations'));
  }
}
