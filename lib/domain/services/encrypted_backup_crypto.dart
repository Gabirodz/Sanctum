import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:pointycastle/export.dart';

/// Self-contained authenticated encryption envelope for NativeTavern JSON and
/// cloud backups using PBKDF2-HMAC-SHA256 + AES-256-GCM.
class EncryptedBackupCrypto {
  EncryptedBackupCrypto._();

  /// Envelope format identifier for JSON backups (`.ntb` / `.ntb.enc`).
  static const String envelopeFormat = 'nativetavern-encrypted-backup';

  /// Envelope format identifier for encrypted media sidecars (`.ntm`).
  static const String mediaEnvelopeFormat = 'nativetavern-encrypted-media';

  /// Current envelope format version.
  static const int currentVersion = 1;

  /// KDF algorithm identifier persisted in the envelope header.
  static const String kdfAlgorithm = 'pbkdf2-sha256';

  /// Random salt length in bytes (256 bits).
  static const int saltLength = 32;

  /// Minimum and maximum accepted salt lengths on decrypt (R24).
  static const int minSaltLength = 16;
  static const int maxSaltLength = 128;

  /// Hard upper bounds on encrypted envelope size before JSON/Base64 decode (R24).
  static const int maxJsonEnvelopeBytes = 128 * 1024 * 1024;
  static const int maxMediaEnvelopeBytes = 512 * 1024 * 1024;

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
    final plaintextBytes = Uint8List.fromList(utf8.encode(jsonEncode(payload)));
    try {
      return await _encryptRawToEnvelopeJson(
        plaintextBytes: plaintextBytes,
        passphrase: passphrase,
        format: envelopeFormat,
        iterations: iterations,
      );
    } finally {
      VaultKeyDerivation.zeroFill(plaintextBytes);
    }
  }

  /// Encrypts raw binary [plaintextBytes] (such as a `.ntm` media ZIP archive)
  /// into an authenticated AES-256-GCM JSON envelope (UTF-8 encoded bytes)
  /// using the same PBKDF2-HMAC-SHA256 + AES-256-GCM envelope format as `.ntb`
  /// backups (R4).
  static Future<Uint8List> encryptBytesPayload(
    Uint8List plaintextBytes,
    String passphrase, {
    int iterations = VaultKeyDerivation.defaultIterations,
  }) async {
    final copy = Uint8List.fromList(plaintextBytes);
    try {
      final envelopeJson = await _encryptRawToEnvelopeJson(
        plaintextBytes: copy,
        passphrase: passphrase,
        format: mediaEnvelopeFormat,
        iterations: iterations,
      );
      return Uint8List.fromList(utf8.encode(envelopeJson));
    } finally {
      VaultKeyDerivation.zeroFill(copy);
    }
  }

  static Future<String> _encryptRawToEnvelopeJson({
    required Uint8List plaintextBytes,
    required String passphrase,
    required String format,
    required int iterations,
  }) async {
    final passphraseError = VaultKeyDerivation.validatePassphrase(passphrase);
    if (passphraseError != null) {
      throw ArgumentError.value(
        '<redacted>',
        'passphrase',
        'Backup passphrase does not meet security requirements: $passphraseError',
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
    final aad = _buildAad(
      format: format,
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
        'format': format,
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
  /// Throws [FormatException] when the envelope structure, size, or encoding is
  /// invalid, and [InvalidVaultPassphraseException] when decryption or GCM tag
  /// verification fails (wrong passphrase or tampered payload).
  static Future<Map<String, dynamic>> decryptJsonPayload(
    String envelopeJson,
    String passphrase, {
    int maxEnvelopeBytes = maxJsonEnvelopeBytes,
  }) async {
    if (envelopeJson.length > maxEnvelopeBytes) {
      throw FormatException(
        'Encrypted backup envelope exceeds maximum size of $maxEnvelopeBytes bytes.',
      );
    }
    final plaintextBytes = await _decryptRawFromEnvelopeJson(
      envelopeJson: envelopeJson,
      passphrase: passphrase,
      expectedFormat: envelopeFormat,
    );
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

  /// Decrypts and authenticates binary envelope bytes produced by
  /// [encryptBytesPayload] (R4).
  static Future<Uint8List> decryptBytesPayload(
    Uint8List envelopeBytes,
    String passphrase, {
    int maxEnvelopeBytes = maxMediaEnvelopeBytes,
  }) async {
    if (envelopeBytes.length > maxEnvelopeBytes) {
      throw FormatException(
        'Encrypted media envelope exceeds maximum size of $maxEnvelopeBytes bytes.',
      );
    }
    final String envelopeJson;
    try {
      envelopeJson = utf8.decode(envelopeBytes);
    } catch (error) {
      throw FormatException('Invalid encrypted media envelope encoding: $error');
    }
    return _decryptRawFromEnvelopeJson(
      envelopeJson: envelopeJson,
      passphrase: passphrase,
      expectedFormat: mediaEnvelopeFormat,
    );
  }

  static Future<Uint8List> _decryptRawFromEnvelopeJson({
    required String envelopeJson,
    required String passphrase,
    required String expectedFormat,
  }) async {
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
    if (format is! String || format != expectedFormat) {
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

    // Bound salt Base64 length before decoding to prevent allocation DoS (R24).
    if (saltB64.length > maxSaltLength * 2) {
      throw FormatException(
        'Invalid backup salt length (must be between $minSaltLength and $maxSaltLength bytes).',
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

    if (saltBytes.length < minSaltLength || saltBytes.length > maxSaltLength) {
      throw FormatException(
        'Invalid backup salt length: expected $minSaltLength-$maxSaltLength bytes, '
        'got ${saltBytes.length}.',
      );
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

    return plaintextBytes;
  }

  /// Reads [file] only after checking `await file.length() <= maxEnvelopeBytes`
  /// (S24) and decrypts the JSON backup envelope.
  static Future<Map<String, dynamic>> decryptJsonFile(
    File file,
    String passphrase, {
    int maxEnvelopeBytes = maxJsonEnvelopeBytes,
  }) async {
    final Uint8List rawBytes;
    try {
      rawBytes = await BoundedZipReader.readFileWithCap(
        file,
        maxBytes: maxEnvelopeBytes,
        label: 'encrypted backup envelope',
      );
    } on BoundedZipException catch (error) {
      throw FormatException(error.message);
    }
    final String envelopeJson;
    try {
      envelopeJson = utf8.decode(rawBytes);
    } catch (error) {
      throw FormatException('Invalid encrypted backup encoding: $error');
    }
    return decryptJsonPayload(
      envelopeJson,
      passphrase,
      maxEnvelopeBytes: maxEnvelopeBytes,
    );
  }

  /// Reads [file] only after checking `await file.length() <= maxEnvelopeBytes`
  /// (S24) and decrypts the binary media sidecar envelope.
  static Future<Uint8List> decryptBytesFile(
    File file,
    String passphrase, {
    int maxEnvelopeBytes = maxMediaEnvelopeBytes,
  }) async {
    final Uint8List rawBytes;
    try {
      rawBytes = await BoundedZipReader.readFileWithCap(
        file,
        maxBytes: maxEnvelopeBytes,
        label: 'encrypted media envelope',
      );
    } on BoundedZipException catch (error) {
      throw FormatException(error.message);
    }
    return decryptBytesPayload(
      rawBytes,
      passphrase,
      maxEnvelopeBytes: maxEnvelopeBytes,
    );
  }

  /// Checks [file] length BEFORE reading and returns `true` when it appears to
  /// be a NativeTavern encrypted JSON backup envelope (S24).
  static Future<bool> isEncryptedBackupFile(
    File file, {
    int maxEnvelopeBytes = maxJsonEnvelopeBytes,
  }) async {
    try {
      final length = await file.length();
      if (length <= 0 || length > maxEnvelopeBytes) return false;
      final rawBytes = await BoundedZipReader.readFileWithCap(
        file,
        maxBytes: maxEnvelopeBytes,
        label: 'encrypted backup envelope',
      );
      return isEncryptedBackupEnvelope(utf8.decode(rawBytes));
    } catch (_) {
      return false;
    }
  }

  /// Checks [file] length BEFORE reading and returns `true` when it appears to
  /// be a NativeTavern encrypted media sidecar envelope (S24).
  static Future<bool> isEncryptedMediaFile(
    File file, {
    int maxEnvelopeBytes = maxMediaEnvelopeBytes,
  }) async {
    try {
      final length = await file.length();
      if (length <= 0 || length > maxEnvelopeBytes) return false;
      final rawBytes = await BoundedZipReader.readFileWithCap(
        file,
        maxBytes: maxEnvelopeBytes,
        label: 'encrypted media envelope',
      );
      return isEncryptedMediaEnvelope(rawBytes);
    } catch (_) {
      return false;
    }
  }

  /// Returns `true` when [raw] appears to be a NativeTavern encrypted backup
  /// JSON envelope. Never throws on arbitrary or malformed strings.
  static bool isEncryptedBackupEnvelope(String raw) {
    if (raw.isEmpty || raw.length > maxJsonEnvelopeBytes) {
      return false;
    }
    return _hasEnvelopeShape(raw, envelopeFormat);
  }

  /// Returns `true` when [rawBytes] appears to be a NativeTavern encrypted
  /// media sidecar envelope.
  static bool isEncryptedMediaEnvelope(Uint8List rawBytes) {
    if (rawBytes.isEmpty || rawBytes.length > maxMediaEnvelopeBytes) {
      return false;
    }
    try {
      return _hasEnvelopeShape(utf8.decode(rawBytes), mediaEnvelopeFormat);
    } catch (_) {
      return false;
    }
  }

  static bool _hasEnvelopeShape(String raw, String expectedFormat) {
    final trimmed = raw.trimLeft();
    if (!trimmed.startsWith('{')) {
      return false;
    }
    try {
      final decoded = jsonDecode(trimmed);
      if (decoded is! Map<String, dynamic>) {
        return false;
      }
      return decoded['format'] == expectedFormat &&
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
