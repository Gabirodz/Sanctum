import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:pointycastle/digests/sha256.dart';
import 'package:pointycastle/key_derivators/api.dart';
import 'package:pointycastle/key_derivators/pbkdf2.dart';
import 'package:pointycastle/macs/hmac.dart';

/// Qualitative strength tier for a user-chosen vault passphrase.
enum PassphraseStrength {
  weak,
  fair,
  strong,
}

/// Cryptographic key derivation and passphrase helpers for NativeTavern's
/// local encrypted vault (PBKDF2-HMAC-SHA256 -> SQLCipher raw 256-bit key).
class VaultKeyDerivation {
  VaultKeyDerivation._();

  /// Default random salt length in bytes (256 bits).
  static const int defaultSaltLength = 32;

  /// Default derived raw key length in bytes (256 bits / 64 hex chars).
  static const int defaultKeyLength = 32;

  /// OWASP recommended minimum iteration count for PBKDF2-HMAC-SHA256.
  static const int defaultIterations = 600000;

  /// Minimum accepted passphrase length when creating a new vault.
  static const int minPassphraseLength = 12;

  /// SHA-256 HMAC block size in bytes.
  static const int _hmacBlockSize = 64;

  static const String _hexAlphabet = '0123456789abcdef';

  static final RegExp _lowerPattern = RegExp(r'[a-z]');
  static final RegExp _upperPattern = RegExp(r'[A-Z]');
  static final RegExp _digitPattern = RegExp(r'[0-9]');
  static final RegExp _symbolPattern = RegExp(r'[^a-zA-Z0-9]');

  /// Generates a cryptographically secure random salt using [Random.secure].
  static Uint8List generateSalt([int length = defaultSaltLength]) {
    if (length <= 0) {
      throw ArgumentError.value(length, 'length', 'Salt length must be positive');
    }
    final random = Random.secure();
    final salt = Uint8List(length);
    for (var i = 0; i < length; i++) {
      salt[i] = random.nextInt(256);
    }
    return salt;
  }

  /// Synchronously derives raw key bytes using PBKDF2-HMAC-SHA256.
  ///
  /// When [devicePepper] is provided and non-empty, key derivation runs over
  /// `utf8(passphrase) || 0x00 || devicePepper` so the derived key is bound to
  /// both the user passphrase and the hardware-keystore device secret. When
  /// [devicePepper] is `null` or empty, derives over `utf8(passphrase)` alone.
  ///
  /// Callers should zero the returned [Uint8List] with [zeroFill] once it is no
  /// longer needed.
  static Uint8List deriveRawKeyBytes({
    required String passphrase,
    required Uint8List salt,
    int iterations = defaultIterations,
    int keyLength = defaultKeyLength,
    Uint8List? devicePepper,
  }) {
    if (salt.isEmpty) {
      throw ArgumentError.value(salt, 'salt', 'Salt must not be empty');
    }
    if (iterations <= 0) {
      throw ArgumentError.value(
        iterations,
        'iterations',
        'Iteration count must be positive',
      );
    }
    if (keyLength <= 0) {
      throw ArgumentError.value(
        keyLength,
        'keyLength',
        'Key length must be positive',
      );
    }

    final passphraseBytes = Uint8List.fromList(utf8.encode(passphrase));
    final hasPepper = devicePepper != null && devicePepper.isNotEmpty;
    final Uint8List inputBytes;
    if (hasPepper) {
      inputBytes = Uint8List(passphraseBytes.length + 1 + devicePepper.length);
      inputBytes.setRange(0, passphraseBytes.length, passphraseBytes);
      inputBytes[passphraseBytes.length] = 0x00;
      inputBytes.setRange(
        passphraseBytes.length + 1,
        inputBytes.length,
        devicePepper,
      );
      zeroFill(passphraseBytes);
    } else {
      inputBytes = passphraseBytes;
    }

    final derivator = PBKDF2KeyDerivator(HMac(SHA256Digest(), _hmacBlockSize));
    final out = Uint8List(keyLength);
    try {
      derivator.init(Pbkdf2Parameters(salt, iterations, keyLength));
      derivator.deriveKey(inputBytes, 0, out, 0);
      return out;
    } finally {
      zeroFill(inputBytes);
      zeroFill(passphraseBytes);
      derivator.reset();
    }
  }

  /// Synchronously derives a lowercase hexadecimal raw key using
  /// PBKDF2-HMAC-SHA256.
  ///
  /// When [devicePepper] is non-empty, binds the derived key to both
  /// [passphrase] and [devicePepper].
  static String deriveRawKeyHex({
    required String passphrase,
    required Uint8List salt,
    int iterations = defaultIterations,
    int keyLength = defaultKeyLength,
    Uint8List? devicePepper,
  }) {
    final rawKey = deriveRawKeyBytes(
      passphrase: passphrase,
      salt: salt,
      iterations: iterations,
      keyLength: keyLength,
      devicePepper: devicePepper,
    );
    try {
      return bytesToHex(rawKey);
    } finally {
      zeroFill(rawKey);
    }
  }

  /// Asynchronously derives a lowercase hexadecimal raw key inside a background
  /// [Isolate] so the Flutter UI thread remains responsive during unlock.
  ///
  /// With the default [keyLength] of 32 bytes, returns a 64-character lowercase
  /// hex string suitable for SQLCipher `PRAGMA key = "x'<64-hex>'"`.
  static Future<String> deriveRawKeyHexAsync({
    required String passphrase,
    required Uint8List salt,
    int iterations = defaultIterations,
    int keyLength = defaultKeyLength,
    Uint8List? devicePepper,
  }) async {
    if (salt.isEmpty) {
      throw ArgumentError.value(salt, 'salt', 'Salt must not be empty');
    }
    if (iterations <= 0) {
      throw ArgumentError.value(
        iterations,
        'iterations',
        'Iteration count must be positive',
      );
    }
    if (keyLength <= 0) {
      throw ArgumentError.value(
        keyLength,
        'keyLength',
        'Key length must be positive',
      );
    }

    final saltCopy = Uint8List.fromList(salt);
    final pepperCopy = devicePepper != null && devicePepper.isNotEmpty
        ? Uint8List.fromList(devicePepper)
        : null;
    try {
      return await Isolate.run<String>(() {
        final rawKey = deriveRawKeyBytes(
          passphrase: passphrase,
          salt: saltCopy,
          iterations: iterations,
          keyLength: keyLength,
          devicePepper: pepperCopy,
        );
        try {
          return bytesToHex(rawKey);
        } finally {
          zeroFill(rawKey);
          zeroFill(saltCopy);
          if (pepperCopy != null) {
            zeroFill(pepperCopy);
          }
        }
      });
    } finally {
      zeroFill(saltCopy);
      if (pepperCopy != null) {
        zeroFill(pepperCopy);
      }
    }
  }

  /// Encodes [bytes] into a lowercase hexadecimal string.
  static String bytesToHex(Uint8List bytes) {
    final codeUnits = Uint8List(bytes.length * 2);
    try {
      for (var i = 0; i < bytes.length; i++) {
        final byte = bytes[i];
        codeUnits[i * 2] = _hexAlphabet.codeUnitAt((byte >> 4) & 0x0f);
        codeUnits[i * 2 + 1] = _hexAlphabet.codeUnitAt(byte & 0x0f);
      }
      return String.fromCharCodes(codeUnits);
    } finally {
      zeroFill(codeUnits);
    }
  }

  /// Decodes an even-length hexadecimal string into raw bytes.
  ///
  /// Throws a [FormatException] if [hex] has odd length or non-hex characters.
  static Uint8List hexToBytes(String hex) {
    if (hex.length.isOdd) {
      throw const FormatException('Hex string must have an even length.');
    }
    final byteCount = hex.length ~/ 2;
    final out = Uint8List(byteCount);
    for (var i = 0; i < byteCount; i++) {
      final high = _decodeHexNibble(hex.codeUnitAt(i * 2));
      final low = _decodeHexNibble(hex.codeUnitAt(i * 2 + 1));
      out[i] = (high << 4) | low;
    }
    return out;
  }

  /// Overwrites every element of [bytes] with zero in place.
  static void zeroFill(Uint8List bytes) {
    bytes.fillRange(0, bytes.length, 0);
  }

  /// Validates a newly chosen passphrase against minimum length and strength
  /// rules (at least [minPassphraseLength] characters and at least
  /// [PassphraseStrength.fair]).
  ///
  /// Returns `null` when valid, or a user-facing validation error message.
  static String? validatePassphrase(String passphrase) {
    if (passphrase.isEmpty) {
      return 'Passphrase is required.';
    }
    if (passphrase.length < minPassphraseLength) {
      return 'Passphrase must be at least $minPassphraseLength characters.';
    }
    if (evaluateStrength(passphrase) == PassphraseStrength.weak) {
      return 'Passphrase is too weak. Use a mix of character types or a longer passphrase.';
    }
    return null;
  }

  /// Returns `true` when [passphrase] satisfies minimum validation rules.
  static bool isValidPassphrase(String passphrase) {
    return validatePassphrase(passphrase) == null;
  }

  /// Evaluates the qualitative strength of [passphrase].
  static PassphraseStrength evaluateStrength(String passphrase) {
    if (passphrase.length < minPassphraseLength) {
      return PassphraseStrength.weak;
    }

    final uniqueChars = passphrase.runes.toSet().length;
    if (uniqueChars < 4) {
      return PassphraseStrength.weak;
    }

    var varietyCount = 0;
    if (_lowerPattern.hasMatch(passphrase)) varietyCount++;
    if (_upperPattern.hasMatch(passphrase)) varietyCount++;
    if (_digitPattern.hasMatch(passphrase)) varietyCount++;
    if (_symbolPattern.hasMatch(passphrase)) varietyCount++;

    var score = 0;
    if (passphrase.length >= minPassphraseLength) score++;
    if (passphrase.length >= 16) score++;
    if (passphrase.length >= 20) score++;
    if (varietyCount >= 2) score++;
    if (varietyCount >= 3) score++;
    if (varietyCount >= 4) score++;

    if (score >= 4) {
      return PassphraseStrength.strong;
    }
    if (score >= 2) {
      return PassphraseStrength.fair;
    }
    return PassphraseStrength.weak;
  }

  static int _decodeHexNibble(int codeUnit) {
    if (codeUnit >= 0x30 && codeUnit <= 0x39) {
      return codeUnit - 0x30;
    }
    if (codeUnit >= 0x61 && codeUnit <= 0x66) {
      return codeUnit - 0x61 + 10;
    }
    if (codeUnit >= 0x41 && codeUnit <= 0x46) {
      return codeUnit - 0x41 + 10;
    }
    throw FormatException(
      'Invalid hexadecimal character: "${String.fromCharCode(codeUnit)}".',
    );
  }
}
