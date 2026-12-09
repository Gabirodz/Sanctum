import 'dart:typed_data';

import 'package:crypto/crypto.dart' as dart_crypto;
import 'package:pointycastle/export.dart';

/// Cryptographic primitives used to verify hardware attestation evidence.
class TeeAttestationCrypto {
  TeeAttestationCrypto._();

  static final ECDomainParameters _secp256r1 = ECCurve_secp256r1();
  static final ECDomainParameters _secp384r1 = ECCurve_secp384r1();
  static final BigInt _secp256r1P = BigInt.parse(
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
    radix: 16,
  );
  static final BigInt _secp384r1P = BigInt.parse(
    'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe'
    'ffffffff0000000000000000ffffffff',
    radix: 16,
  );

  static final RegExp _hexBytesPattern = RegExp(r'^(?:[0-9a-fA-F]{2})*$');

  /// Encodes [bytes] as a lowercase hexadecimal string.
  static String bytesToHex(Uint8List bytes) {
    final buffer = StringBuffer();
    for (final b in bytes) {
      buffer.write(b.toRadixString(16).padLeft(2, '0'));
    }
    return buffer.toString();
  }

  /// Decodes a hexadecimal string with an optional `0x` / `0X` prefix.
  /// Returns `null` if the remaining digits are invalid or have odd length.
  static Uint8List? parseHex(String hex) {
    final stripped =
        (hex.startsWith('0x') || hex.startsWith('0X')) ? hex.substring(2) : hex;
    if (!_hexBytesPattern.hasMatch(stripped)) {
      return null;
    }
    final byteCount = stripped.length ~/ 2;
    final out = Uint8List(byteCount);
    for (var i = 0; i < byteCount; i++) {
      out[i] = int.parse(stripped.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  /// Computes SHA-256 over [input] and returns the 32-byte digest.
  static Uint8List sha256Bytes(Uint8List input) {
    return Uint8List.fromList(dart_crypto.sha256.convert(input).bytes);
  }

  /// Constant-time byte-slice equality check.
  static bool constantTimeEquals(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  /// Verifies an ECDSA P-256 (`secp256r1`) signature `(r, s)` over [message]
  /// with SHA-256. [publicKey64Or65] may be 64-byte raw `X || Y` or 65-byte
  /// uncompressed `0x04 || X || Y`.
  static bool verifyEcdsaP256Signature({
    required Uint8List message,
    required BigInt r,
    required BigInt s,
    required Uint8List publicKey64Or65,
    Digest? digest,
  }) {
    final uncompressed = _normalizeUncompressedEcPoint(publicKey64Or65, 32);
    if (uncompressed == null) return false;
    return _verifyEcdsaWithCurve(
      message: message,
      r: r,
      s: s,
      uncompressedPoint: uncompressed,
      domain: _secp256r1,
      primeP: _secp256r1P,
      coordBytes: 32,
      digest: digest ?? SHA256Digest(),
    );
  }

  /// Verifies a raw 64-byte (`r(32) || s(32)`) ECDSA P-256 SHA-256 signature.
  static bool verifyEcdsaP256RawSignature({
    required Uint8List message,
    required Uint8List signature64,
    required Uint8List publicKey64Or65,
  }) {
    if (signature64.length != 64) return false;
    final r = _bytesToBigInt(signature64.sublist(0, 32));
    final s = _bytesToBigInt(signature64.sublist(32, 64));
    return verifyEcdsaP256Signature(
      message: message,
      r: r,
      s: s,
      publicKey64Or65: publicKey64Or65,
    );
  }

  /// Verifies an ECDSA P-384 (`secp384r1`) signature `(r, s)` over [message]
  /// with SHA-384. [publicKey96Or97] may be 96-byte raw `X || Y` or 97-byte
  /// uncompressed `0x04 || X || Y`.
  static bool verifyEcdsaP384Signature({
    required Uint8List message,
    required BigInt r,
    required BigInt s,
    required Uint8List publicKey96Or97,
    Digest? digest,
  }) {
    final uncompressed = _normalizeUncompressedEcPoint(publicKey96Or97, 48);
    if (uncompressed == null) return false;
    return _verifyEcdsaWithCurve(
      message: message,
      r: r,
      s: s,
      uncompressedPoint: uncompressed,
      domain: _secp384r1,
      primeP: _secp384r1P,
      coordBytes: 48,
      digest: digest ?? SHA384Digest(),
    );
  }

  /// Verifies a raw 96-byte (`r(48) || s(48)`) ECDSA P-384 SHA-384 signature.
  static bool verifyEcdsaP384RawSignature({
    required Uint8List message,
    required Uint8List signature96,
    required Uint8List publicKey96Or97,
  }) {
    if (signature96.length != 96) return false;
    final r = _bytesToBigInt(signature96.sublist(0, 48));
    final s = _bytesToBigInt(signature96.sublist(48, 96));
    return verifyEcdsaP384Signature(
      message: message,
      r: r,
      s: s,
      publicKey96Or97: publicKey96Or97,
    );
  }

  /// Verifies an RSASSA-PKCS1-v1_5 SHA-256 signature (`RS256`).
  static bool verifyRsaPkcs1v15Sha256({
    required Uint8List message,
    required Uint8List signature,
    required BigInt modulus,
    required BigInt exponent,
  }) {
    try {
      if (modulus.bitLength < 2048 ||
          exponent < BigInt.from(3) ||
          exponent.isEven) {
        return false;
      }
      final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
        ..init(
          false,
          PublicKeyParameter<RSAPublicKey>(RSAPublicKey(modulus, exponent)),
        );
      return signer.verifySignature(message, RSASignature(signature));
    } catch (_) {
      return false;
    }
  }

  static Uint8List? _normalizeUncompressedEcPoint(
    Uint8List raw,
    int coordBytes,
  ) {
    final fullLen = 1 + coordBytes * 2;
    if (raw.length == coordBytes * 2) {
      final out = Uint8List(fullLen);
      out[0] = 0x04;
      out.setRange(1, fullLen, raw);
      return out;
    }
    if (raw.length == fullLen && raw[0] == 0x04) {
      return raw;
    }
    return null;
  }

  static bool _verifyEcdsaWithCurve({
    required Uint8List message,
    required BigInt r,
    required BigInt s,
    required Uint8List uncompressedPoint,
    required ECDomainParameters domain,
    required BigInt primeP,
    required int coordBytes,
    required Digest digest,
  }) {
    try {
      if (r < BigInt.one || r >= domain.n || s < BigInt.one || s >= domain.n) {
        return false;
      }
      if (uncompressedPoint.length != 1 + coordBytes * 2 ||
          uncompressedPoint[0] != 0x04) {
        return false;
      }
      final x = _bytesToBigInt(uncompressedPoint.sublist(1, 1 + coordBytes));
      final y = _bytesToBigInt(
        uncompressedPoint.sublist(1 + coordBytes, 1 + coordBytes * 2),
      );
      if (x >= primeP || y >= primeP) return false;

      final a = domain.curve.a!.toBigInteger()! % primeP;
      final b = domain.curve.b!.toBigInteger()! % primeP;
      final lhs = (y * y) % primeP;
      final rhs = (x.modPow(BigInt.from(3), primeP) + (a * x) + b) % primeP;
      if (lhs != rhs) return false;

      final point = domain.curve.decodePoint(uncompressedPoint);
      if (point == null || point.isInfinity || point.isCompressed) {
        return false;
      }

      final signer = ECDSASigner(digest)
        ..init(
          false,
          PublicKeyParameter<ECPublicKey>(ECPublicKey(point, domain)),
        );
      return signer.verifySignature(message, ECSignature(r, s));
    } catch (_) {
      return false;
    }
  }

  static BigInt _bytesToBigInt(Uint8List bytes) {
    var result = BigInt.zero;
    for (final byte in bytes) {
      result = (result << 8) | BigInt.from(byte);
    }
    return result;
  }
}
