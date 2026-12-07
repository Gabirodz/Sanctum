import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as dart_crypto;
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:pointycastle/export.dart';

/// Ephemeral `secp256k1` key pair used for one Venice E2EE request/response
/// session. Call [dispose] as soon as the session completes to wipe [privateKey]
/// from memory.
class VeniceEphemeralKeyPair {
  final Uint8List privateKey;
  final String publicKeyHex;
  bool _disposed = false;

  VeniceEphemeralKeyPair({
    required this.privateKey,
    required this.publicKeyHex,
  });

  bool get isDisposed => _disposed;

  /// Overwrites [privateKey] bytes with zeros and marks this key pair disposed.
  void dispose() {
    if (_disposed) return;
    VeniceE2eeCrypto.zeroFill(privateKey);
    _disposed = true;
  }
}

/// Client-side cryptographic primitives for Venice AI E2EE & TEE verification,
/// matching `docs.venice.ai/guides/features/tee-e2ee-models` and
/// `veniceai/venice-cli` (`src/lib/e2ee.ts`) byte-for-byte.
class VeniceE2eeCrypto {
  VeniceE2eeCrypto._();

  static final List<int> _hkdfInfoBytes =
      List<int>.unmodifiable(utf8.encode('ecdsa_encryption'));

  /// HKDF info bytes (`"ecdsa_encryption"`).
  static Uint8List get hkdfInfo => Uint8List.fromList(_hkdfInfoBytes);

  /// Uncompressed secp256k1 public key length (`0x04 || x(32) || y(32)`).
  static const int ephemeralPubLength = 65;

  /// AES-256-GCM nonce length in bytes.
  static const int nonceLength = 12;

  /// AES-256-GCM authentication tag length in bytes (128 bits).
  static const int aesGcmTagLength = 16;

  /// Minimum hex length of a valid encrypted payload:
  /// `(65 + 12 + 16) * 2 = 186` hex characters.
  static const int minEncryptedHexLength =
      (ephemeralPubLength + nonceLength + aesGcmTagLength) * 2;

  static const int _addressLength = 20;
  static const int _privateKeyLength = 32;

  static final ECDomainParameters _secp256k1 = ECCurve_secp256k1();
  static final ECDomainParameters _secp256r1 = ECCurve_secp256r1();
  static final ECDomainParameters _secp384r1 = ECCurve_secp384r1();
  static final BigInt _secp256k1P = BigInt.parse(
    'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f',
    radix: 16,
  );
  static final BigInt _secp256k1B = BigInt.from(7);
  static final BigInt _secp256k1SqrtExp = (_secp256k1P + BigInt.one) >> 2;
  static final BigInt _secp256r1P = BigInt.parse(
    'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff',
    radix: 16,
  );
  static final BigInt _secp384r1P = BigInt.parse(
    'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe'
    'ffffffff0000000000000000ffffffff',
    radix: 16,
  );
  static final BigInt _byteMask = BigInt.from(0xff);

  static final RegExp _hexBytesPattern = RegExp(r'^(?:[0-9a-fA-F]{2})*$');
  static final RegExp _hexOnlyPattern = RegExp(r'^[0-9a-fA-F]+$');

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

  /// Overwrites every byte of [bytes] with `0`.
  static void zeroFill(Uint8List bytes) {
    bytes.fillRange(0, bytes.length, 0);
  }

  /// Generates a cryptographically secure lowercase hex nonce of [byteLength]
  /// bytes (default 32 bytes -> 64 hex chars).
  static String generateSecureNonceHex([int byteLength = 32]) {
    if (byteLength <= 0) {
      throw ArgumentError.value(
        byteLength,
        'byteLength',
        'Nonce byte length must be positive',
      );
    }
    final random = Random.secure();
    final bytes = Uint8List(byteLength);
    for (var i = 0; i < byteLength; i++) {
      bytes[i] = random.nextInt(256);
    }
    return bytesToHex(bytes);
  }

  /// Generates a fresh ephemeral `secp256k1` key pair using [Random.secure]
  /// with uniform rejection sampling over `1 <= d < n`.
  static VeniceEphemeralKeyPair generateEphemeralKeyPair() {
    final privateKey = _generateRandomPrivateKeyBytes();
    final d = _bytesToBigInt(privateKey);
    final publicPoint = _secp256k1.G * d;
    if (publicPoint == null || publicPoint.isInfinity) {
      zeroFill(privateKey);
      throw StateError('Failed to derive secp256k1 public key');
    }
    final publicKeyHex = bytesToHex(publicPoint.getEncoded(false));
    return VeniceEphemeralKeyPair(
      privateKey: privateKey,
      publicKeyHex: publicKeyHex,
    );
  }

  /// Validates a client ephemeral public key hex string for the
  /// `X-Venice-Client-Pubkey` header.
  ///
  /// Throws [ArgumentError] unless [pubkeyHex] is exactly 130 hex characters,
  /// starts with `04`, and decodes to a valid non-infinity point on `secp256k1`.
  static void validateClientPubkey(String pubkeyHex) {
    if (pubkeyHex.length != ephemeralPubLength * 2 ||
        !pubkeyHex.startsWith('04') ||
        !_hexOnlyPattern.hasMatch(pubkeyHex)) {
      throw ArgumentError(
        'Invalid client public key: expected 130 hex characters starting with 04',
      );
    }
    final parsed = parseSecp256k1PublicKey(pubkeyHex);
    if (parsed == null) {
      throw ArgumentError(
        'Invalid client public key: not a valid non-infinity point on secp256k1',
      );
    }
  }

  /// Decodes an uncompressed `secp256k1` public key from hex (optional `0x`
  /// prefix, optional leading `04` byte for 64-byte raw X||Y coordinates).
  ///
  /// Explicitly verifies `0 <= x < p`, `0 <= y < p`, curve membership
  /// `y^2 mod p == (x^3 + 7) mod p`, and non-infinity uncompressed encoding.
  /// Returns the 65-byte uncompressed encoding, or `null` if invalid.
  static Uint8List? parseSecp256k1PublicKey(String hex) {
    final keyBytes = parseHex(hex);
    if (keyBytes == null) return null;

    Uint8List uncompressed;
    if (keyBytes.length == ephemeralPubLength - 1) {
      uncompressed = Uint8List(ephemeralPubLength);
      uncompressed[0] = 0x04;
      uncompressed.setRange(1, ephemeralPubLength, keyBytes);
    } else if (keyBytes.length == ephemeralPubLength && keyBytes[0] == 0x04) {
      uncompressed = keyBytes;
    } else {
      return null;
    }

    final point = _decodeValidUncompressedPoint(uncompressed);
    if (point == null) return null;
    return uncompressed;
  }

  /// Derives a 32-byte AES-256 key from [privateKey] (32-byte scalar) and
  /// [peerUncompressedPubKey] (65-byte uncompressed `secp256k1` point) via
  /// ECDH X-coordinate + HKDF-SHA256 (empty/null salt, info `"ecdsa_encryption"`).
  static Uint8List deriveAesKey(
    Uint8List privateKey,
    Uint8List peerUncompressedPubKey,
  ) {
    if (privateKey.length != _privateKeyLength) {
      throw ArgumentError(
        'Invalid private key length: expected $_privateKeyLength bytes, got ${privateKey.length}',
      );
    }
    final d = _bytesToBigInt(privateKey);
    if (d < BigInt.one || d >= _secp256k1.n) {
      throw ArgumentError('Private key scalar out of secp256k1 range [1, n-1]');
    }

    final peerPoint = _decodeValidUncompressedPoint(peerUncompressedPubKey);
    if (peerPoint == null) {
      throw ArgumentError(
        'Peer public key is not a valid uncompressed secp256k1 point',
      );
    }

    final sharedPoint = peerPoint * d;
    if (sharedPoint == null || sharedPoint.isInfinity || sharedPoint.x == null) {
      throw StateError('ECDH produced invalid point at infinity');
    }

    final sharedSecret = _bigIntToBytes32(sharedPoint.x!.toBigInteger()!);
    try {
      final derivator = HKDFKeyDerivator(SHA256Digest())
        ..init(
          HkdfParameters(
            sharedSecret,
            32,
            null,
            Uint8List.fromList(hkdfInfo),
          ),
        );
      final aesKey = Uint8List(32);
      derivator.deriveKey(null, 0, aesKey, 0);
      return aesKey;
    } finally {
      zeroFill(sharedSecret);
    }
  }

  /// Encrypts [plaintext] for the enclave's [modelPublicKeyHex] using a fresh
  /// per-message ephemeral `secp256k1` key pair, ECDH + HKDF-SHA256, and
  /// AES-256-GCM (12-byte random nonce, 128-bit tag).
  ///
  /// Returns lowercase hex encoding of
  /// `ephemeralPub(65) || nonce(12) || ciphertextWithTag`.
  static String encryptMessage(String plaintext, String modelPublicKeyHex) {
    final modelPublicKey = parseSecp256k1PublicKey(modelPublicKeyHex);
    if (modelPublicKey == null) {
      throw ArgumentError(
        'Model public key is not a valid uncompressed secp256k1 key',
      );
    }

    final ephemeral = generateEphemeralKeyPair();
    Uint8List? aesKey;
    try {
      final ephemeralPubBytes = parseHex(ephemeral.publicKeyHex)!;
      aesKey = deriveAesKey(ephemeral.privateKey, modelPublicKey);

      final random = Random.secure();
      final nonce = Uint8List(nonceLength);
      for (var i = 0; i < nonceLength; i++) {
        nonce[i] = random.nextInt(256);
      }

      final cipher = GCMBlockCipher(AESEngine())
        ..init(
          true,
          AEADParameters(
            KeyParameter(aesKey),
            aesGcmTagLength * 8,
            nonce,
            Uint8List(0),
          ),
        );
      final plaintextBytes = Uint8List.fromList(utf8.encode(plaintext));
      final ciphertextAndTag = cipher.process(plaintextBytes);

      final result = Uint8List(
        ephemeralPubLength + nonceLength + ciphertextAndTag.length,
      )
        ..setRange(0, ephemeralPubLength, ephemeralPubBytes)
        ..setRange(
          ephemeralPubLength,
          ephemeralPubLength + nonceLength,
          nonce,
        )
        ..setRange(
          ephemeralPubLength + nonceLength,
          ephemeralPubLength + nonceLength + ciphertextAndTag.length,
          ciphertextAndTag,
        );

      return bytesToHex(result);
    } finally {
      ephemeral.dispose();
      if (aesKey != null) {
        zeroFill(aesKey);
      }
    }
  }

  /// Returns `true` when [s] has at least [minEncryptedHexLength] (186) even
  /// hexadecimal characters.
  static bool isValidEncryptedHex(String s) {
    return s.length >= minEncryptedHexLength &&
        s.length.isEven &&
        _hexOnlyPattern.hasMatch(s);
  }

  /// Decrypts a Venice E2EE encrypted response chunk using [clientPrivateKey].
  ///
  /// Expected binary layout: `serverPub(65) || nonce(12) || ciphertextWithTag`.
  /// Throws [InvalidCipherTextException] if the AES-GCM authentication tag
  /// fails verification.
  static String decryptChunk(
    String ciphertextHex,
    Uint8List clientPrivateKey,
  ) {
    final raw = parseHex(ciphertextHex);
    if (raw == null) {
      throw const FormatException(
        'Invalid ciphertext: expected an even number of hex digits',
      );
    }
    const minBytes = ephemeralPubLength + nonceLength + aesGcmTagLength;
    if (raw.length < minBytes) {
      throw FormatException(
        'Invalid ciphertext: expected at least $minBytes bytes, got ${raw.length}',
      );
    }

    final serverPub = raw.sublist(0, ephemeralPubLength);
    final nonce = raw.sublist(
      ephemeralPubLength,
      ephemeralPubLength + nonceLength,
    );
    final ciphertextAndTag = raw.sublist(ephemeralPubLength + nonceLength);

    if (_decodeValidUncompressedPoint(serverPub) == null) {
      throw ArgumentError(
        'Server ephemeral public key is not a valid uncompressed secp256k1 point',
      );
    }

    final aesKey = deriveAesKey(clientPrivateKey, serverPub);
    try {
      final cipher = GCMBlockCipher(AESEngine())
        ..init(
          false,
          AEADParameters(
            KeyParameter(aesKey),
            aesGcmTagLength * 8,
            nonce,
            Uint8List(0),
          ),
        );
      final decrypted = cipher.process(ciphertextAndTag);
      return utf8.decode(decrypted);
    } finally {
      zeroFill(aesKey);
    }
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

  /// Computes original Ethereum Keccak-256 (NOT NIST SHA3-256).
  static Uint8List keccak256(Uint8List input) {
    final digest = KeccakDigest(256);
    final out = Uint8List(digest.digestSize);
    digest.update(input, 0, input.length);
    digest.doFinal(out, 0);
    return out;
  }

  /// Derives the lowercase 40-hex Ethereum address (no `0x` prefix) from an
  /// uncompressed `secp256k1` public key, or returns `null` if invalid.
  static String? deriveSigningAddressFromKey(String signingKeyHex) {
    final keyBytes = parseSecp256k1PublicKey(signingKeyHex);
    if (keyBytes == null) return null;
    final hash = keccak256(keyBytes.sublist(1));
    return bytesToHex(hash.sublist(12));
  }

  /// Verifies that the Ethereum address derived from [signingKeyHex] matches
  /// the first 20 bytes of TDX [reportDataHex].
  static bool verifyKeyBinding(String signingKeyHex, String reportDataHex) {
    final address = deriveSigningAddressFromKey(signingKeyHex);
    if (address == null) return false;
    final reportData = parseHex(reportDataHex);
    if (reportData == null || reportData.length < _addressLength) return false;
    final expectedAddrBytes = parseHex(address)!;
    return constantTimeEquals(
      expectedAddrBytes,
      reportData.sublist(0, _addressLength),
    );
  }

  /// Checks locally whether [clientNonceHex] is bound into bytes `32..64` of
  /// TDX [reportDataHex].
  ///
  /// Matches Venice's documented nonce binding modes:
  /// - `'raw'`: `REPORTDATA[32..64]` equals the raw 32-byte decoded nonce
  /// - `'sha256'`: `REPORTDATA[32..64]` equals `SHA-256(clientNonceBytes)` or
  ///   `SHA-256(utf8(clientNonceHex))`
  /// - `'none'`: no local nonce binding found
  static String verifyNonceBindingMethod(
    String clientNonceHex,
    String reportDataHex,
  ) {
    final trimmed = clientNonceHex.trim();
    if (trimmed.isEmpty) return 'none';
    final reportData = parseHex(reportDataHex);
    if (reportData == null || reportData.length < 64) return 'none';

    final nonceSlot = reportData.sublist(32, 64);
    final nonceBytes = parseHex(trimmed);

    // 1. Raw 32-byte clientNonce match.
    if (nonceBytes != null &&
        nonceBytes.length == 32 &&
        constantTimeEquals(nonceBytes, nonceSlot)) {
      return 'raw';
    }

    // 2. SHA-256(clientNonceBytes) match.
    if (nonceBytes != null && nonceBytes.isNotEmpty) {
      if (constantTimeEquals(sha256Bytes(nonceBytes), nonceSlot)) {
        return 'sha256';
      }
    }

    // 3. SHA-256(utf8(clientNonceHex)) match (exact and lowercase normalized).
    final utf8Exact = Uint8List.fromList(utf8.encode(trimmed));
    if (constantTimeEquals(sha256Bytes(utf8Exact), nonceSlot)) {
      return 'sha256';
    }
    final strippedLower = trimmed.toLowerCase().replaceFirst(RegExp(r'^0x'), '');
    if (strippedLower != trimmed) {
      final utf8Lower = Uint8List.fromList(utf8.encode(strippedLower));
      if (constantTimeEquals(sha256Bytes(utf8Lower), nonceSlot)) {
        return 'sha256';
      }
    }

    return 'none';
  }

  /// Returns `true` when [clientNonceHex] is locally bound into
  /// `REPORTDATA[32..64]` via either `'raw'` or `'sha256'`.
  static bool verifyNonceBinding(String clientNonceHex, String reportDataHex) {
    return verifyNonceBindingMethod(clientNonceHex, reportDataHex) != 'none';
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
      if (modulus.bitLength < 2048 || exponent < BigInt.from(3) || exponent.isEven) {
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

  /// Recovers the lowercase 40-hex Ethereum signer address from an EIP-191
  /// (`eth_sign`) `secp256k1` signature formatted as `r(32) || s(32) || v(1)`.
  ///
  /// Returns `null` if the signature is malformed or public key recovery fails.
  static String? recoverSignerAddress(String message, String signatureHex) {
    try {
      final sigBytes = parseHex(signatureHex);
      if (sigBytes == null || sigBytes.length != 65) return null;

      final r = _bytesToBigInt(sigBytes.sublist(0, 32));
      final s = _bytesToBigInt(sigBytes.sublist(32, 64));
      var v = sigBytes[64];

      if (v >= 27) {
        v -= 27;
      }
      if (v != 0 && v != 1) return null;

      final n = _secp256k1.n;
      if (r < BigInt.one || r >= n || s < BigInt.one || s >= n) {
        return null;
      }

      // EIP-191 personal message digest (UTF-8 byte length).
      final msgBytes = utf8.encode(message);
      final prefixBytes =
          utf8.encode('\x19Ethereum Signed Message:\n${msgBytes.length}');
      final prefixed = Uint8List(prefixBytes.length + msgBytes.length)
        ..setRange(0, prefixBytes.length, prefixBytes)
        ..setRange(
          prefixBytes.length,
          prefixBytes.length + msgBytes.length,
          msgBytes,
        );
      final msgHash = keccak256(prefixed);
      final e = _bytesToBigInt(msgHash) % n;

      // Recover R from x = r and y parity v on y^2 = x^3 + 7 (mod p).
      final rPoint = _recoverCurvePoint(r, v);
      if (rPoint == null || rPoint.isInfinity) return null;

      // Q = r^{-1} * (s * R - e * G)
      final rInv = r.modInverse(n);
      final u1 = (rInv * ((n - e) % n)) % n;
      final u2 = (rInv * s) % n;

      final p1 = _secp256k1.G * u1;
      final p2 = rPoint * u2;
      if (p1 == null || p2 == null) return null;

      final q = p1 + p2;
      if (q == null || q.isInfinity) return null;

      final pubKeyUncompressed = q.getEncoded(false);
      if (pubKeyUncompressed.length != ephemeralPubLength ||
          pubKeyUncompressed[0] != 0x04) {
        return null;
      }

      final addressHash = keccak256(pubKeyUncompressed.sublist(1));
      return bytesToHex(addressHash.sublist(12));
    } catch (_) {
      return null;
    }
  }

  /// Verifies a TEE completion response signature against
  /// [expectedSigningAddress] and either direct [expectedContent] or
  /// `sha256(expectedRequest):sha256(expectedContent)` (or
  /// `sha256(expectedRequest):sha256(expectedRawResponse)`) when
  /// [expectedRequest] is supplied.
  static VeniceSignatureVerificationResult verifyResponseSignature({
    required String signedText,
    required String signatureHex,
    required String expectedSigningAddress,
    required String expectedContent,
    String? expectedRequest,
    String? expectedRawResponse,
    required String requestId,
  }) {
    final now = DateTime.now().toUtc();
    final expectedAddr = expectedSigningAddress
        .toLowerCase()
        .replaceFirst(RegExp(r'^0x'), '');
    final recoveredAddress = recoverSignerAddress(signedText, signatureHex);

    if (recoveredAddress == null) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        recoveredAddress: null,
        expectedAddress: expectedAddr,
        signedText: signedText,
        error: 'Failed to recover signer address from signature',
        verifiedAt: now,
      );
    }

    if (recoveredAddress != expectedAddr) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        recoveredAddress: recoveredAddress,
        expectedAddress: expectedAddr,
        signedText: signedText,
        error:
            'Recovered signer address $recoveredAddress does not match expected $expectedAddr',
        verifiedAt: now,
      );
    }

    if (expectedRequest != null) {
      return verifyResponseSignatureByHashes(
        signedText: signedText,
        signatureHex: signatureHex,
        expectedSigningAddress: expectedSigningAddress,
        expectedRequestHash: sha256Hex(expectedRequest),
        expectedContentHash: sha256Hex(expectedContent),
        expectedRawResponseHash: expectedRawResponse != null
            ? sha256Hex(expectedRawResponse)
            : null,
        requestId: requestId,
      );
    }

    if (signedText != expectedContent) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        recoveredAddress: recoveredAddress,
        expectedAddress: expectedAddr,
        signedText: signedText,
        error:
            'Signed text does not match expected content (signed: ${signedText.length} chars, expected: ${expectedContent.length} chars)',
        verifiedAt: now,
      );
    }

    return VeniceSignatureVerificationResult(
      requestId: requestId,
      verified: true,
      recoveredAddress: recoveredAddress,
      expectedAddress: expectedAddr,
      signedText: signedText,
      verifiedAt: now,
    );
  }

  /// Verifies an EIP-191 response signature using precomputed SHA-256 hex
  /// digests so callers do not need to retain decrypted plaintext on the heap
  /// after streaming completes (E-9).
  static VeniceSignatureVerificationResult verifyResponseSignatureByHashes({
    required String signedText,
    required String signatureHex,
    required String expectedSigningAddress,
    required String expectedRequestHash,
    required String expectedContentHash,
    String? expectedRawResponseHash,
    required String requestId,
  }) {
    final now = DateTime.now().toUtc();
    final expectedAddr = expectedSigningAddress
        .toLowerCase()
        .replaceFirst(RegExp(r'^0x'), '');
    final recoveredAddress = recoverSignerAddress(signedText, signatureHex);

    if (recoveredAddress == null) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        recoveredAddress: null,
        expectedAddress: expectedAddr,
        signedText: signedText,
        error: 'Failed to recover signer address from signature',
        verifiedAt: now,
      );
    }

    if (recoveredAddress != expectedAddr) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        recoveredAddress: recoveredAddress,
        expectedAddress: expectedAddr,
        signedText: signedText,
        error:
            'Recovered signer address $recoveredAddress does not match expected $expectedAddr',
        verifiedAt: now,
      );
    }

    final expectedContentPair = '$expectedRequestHash:$expectedContentHash';
    final expectedRawPair = expectedRawResponseHash != null
        ? '$expectedRequestHash:$expectedRawResponseHash'
        : null;
    if (signedText != expectedContentPair &&
        (expectedRawPair == null || signedText != expectedRawPair)) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        recoveredAddress: recoveredAddress,
        expectedAddress: expectedAddr,
        signedText: signedText,
        error:
            'Signed hashes do not match the expected request and response',
        verifiedAt: now,
      );
    }

    return VeniceSignatureVerificationResult(
      requestId: requestId,
      verified: true,
      recoveredAddress: recoveredAddress,
      expectedAddress: expectedAddr,
      signedText: signedText,
      verifiedAt: now,
    );
  }

  /// Computes lowercase SHA-256 hex digest over UTF-8 encoded [text].
  static String sha256Hex(String text) {
    return dart_crypto.sha256.convert(utf8.encode(text)).toString();
  }

  static Uint8List _generateRandomPrivateKeyBytes() {
    final random = Random.secure();
    final bytes = Uint8List(_privateKeyLength);
    while (true) {
      for (var i = 0; i < _privateKeyLength; i++) {
        bytes[i] = random.nextInt(256);
      }
      final d = _bytesToBigInt(bytes);
      if (d >= BigInt.one && d < _secp256k1.n) {
        return bytes;
      }
    }
  }

  static ECPoint? _decodeValidUncompressedPoint(Uint8List uncompressed) {
    if (uncompressed.length != ephemeralPubLength || uncompressed[0] != 0x04) {
      return null;
    }
    try {
      final x = _bytesToBigInt(uncompressed.sublist(1, 33));
      final y = _bytesToBigInt(uncompressed.sublist(33, 65));
      if (x >= _secp256k1P || y >= _secp256k1P) {
        return null;
      }

      // Explicitly verify secp256k1 curve equation: y^2 mod p == (x^3 + 7) mod p
      final lhs = (y * y) % _secp256k1P;
      final rhs = (x.modPow(BigInt.from(3), _secp256k1P) + _secp256k1B) %
          _secp256k1P;
      if (lhs != rhs) {
        return null;
      }

      final point = _secp256k1.curve.decodePoint(uncompressed);
      if (point == null || point.isInfinity || point.isCompressed) {
        return null;
      }
      return point;
    } catch (_) {
      return null;
    }
  }

  static ECPoint? _recoverCurvePoint(BigInt x, int parityBit) {
    if (x < BigInt.zero || x >= _secp256k1P) return null;
    final alpha =
        (x.modPow(BigInt.from(3), _secp256k1P) + _secp256k1B) % _secp256k1P;
    final beta = alpha.modPow(_secp256k1SqrtExp, _secp256k1P);
    if ((beta * beta) % _secp256k1P != alpha) {
      return null;
    }
    final y = (beta.isOdd == (parityBit == 1)) ? beta : (_secp256k1P - beta);
    return _secp256k1.curve.createPoint(x, y, false);
  }

  static BigInt _bytesToBigInt(Uint8List bytes) {
    var result = BigInt.zero;
    for (final byte in bytes) {
      result = (result << 8) | BigInt.from(byte);
    }
    return result;
  }

  static Uint8List _bigIntToBytes32(BigInt value) {
    if (value < BigInt.zero || value.bitLength > 256) {
      throw ArgumentError('BigInt does not fit in unsigned 32-byte encoding');
    }
    final out = Uint8List(32);
    var v = value;
    for (var i = 31; i >= 0; i--) {
      out[i] = (v & _byteMask).toInt();
      v >>= 8;
    }
    return out;
  }
}
