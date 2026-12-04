import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as dart_crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
import 'package:pointycastle/export.dart';

/// Test-only helper that signs an EIP-191 personal message using a real
/// `secp256k1` private key and deterministic nonces so we can test both
/// `v = 0/1` and `v = 27/28` (and both even/odd R.y parities).
String _signEip191(
  String message,
  Uint8List privateKeyBytes, {
  BigInt? nonceK,
  bool ethereumVOffset = true,
}) {
  final domain = ECCurve_secp256k1();
  final n = domain.n;
  final halfN = n >> 1;

  BigInt bytesToBigInt(Uint8List bytes) {
    var acc = BigInt.zero;
    for (final b in bytes) {
      acc = (acc << 8) | BigInt.from(b);
    }
    return acc;
  }

  Uint8List bigIntToBytes32(BigInt value) {
    final out = Uint8List(32);
    var v = value;
    for (var i = 31; i >= 0; i--) {
      out[i] = (v & BigInt.from(0xff)).toInt();
      v >>= 8;
    }
    return out;
  }

  final d = bytesToBigInt(privateKeyBytes);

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
  final msgHash = VeniceE2eeCrypto.keccak256(prefixed);
  final e = bytesToBigInt(msgHash) % n;

  final k = nonceK ??
      BigInt.parse(
        '3b9aca00a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef012345678',
        radix: 16,
      );
  final rPoint = (domain.G * k)!;
  final r = rPoint.x!.toBigInteger()! % n;
  var parity = rPoint.y!.toBigInteger()!.isOdd ? 1 : 0;

  var s = (k.modInverse(n) * ((e + (r * d) % n) % n)) % n;
  if (s > halfN) {
    s = n - s;
    parity ^= 1;
  }

  final v = ethereumVOffset ? (27 + parity) : parity;
  final sig = Uint8List(65)
    ..setRange(0, 32, bigIntToBytes32(r))
    ..setRange(32, 64, bigIntToBytes32(s))
    ..[64] = v;
  return VeniceE2eeCrypto.bytesToHex(sig);
}

Uint8List _independentHkdfSha256Venice(Uint8List sharedSecret32) {
  // RFC 5869 with zero-salt (32 zero bytes) and info = "ecdsa_encryption"
  final prk = dart_crypto.Hmac(dart_crypto.sha256, Uint8List(32))
      .convert(sharedSecret32)
      .bytes;
  final info = utf8.encode('ecdsa_encryption');
  final t1Input = Uint8List(info.length + 1)
    ..setRange(0, info.length, info)
    ..[info.length] = 0x01;
  final okm = dart_crypto.Hmac(dart_crypto.sha256, prk).convert(t1Input).bytes;
  return Uint8List.fromList(okm);
}

void main() {
  group('Keccak-256 (Ethereum original)', () {
    test('matches official empty-input Keccak-256 test vector', () {
      final hash = VeniceE2eeCrypto.keccak256(Uint8List(0));
      expect(
        VeniceE2eeCrypto.bytesToHex(hash),
        'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
      );
    });

    test('matches Keccak-256("abc") and differs from NIST SHA3-256', () {
      final hash =
          VeniceE2eeCrypto.keccak256(Uint8List.fromList(utf8.encode('abc')));
      expect(
        VeniceE2eeCrypto.bytesToHex(hash),
        '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45',
      );
    });
  });

  group('HKDF-SHA256 RFC 5869 & Venice ECDH derivation', () {
    test('matches RFC 5869 Test Case 1 (explicit salt and info)', () {
      final ikm = VeniceE2eeCrypto.parseHex(
        '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
      )!;
      final salt = VeniceE2eeCrypto.parseHex('000102030405060708090a0b0c')!;
      final info = VeniceE2eeCrypto.parseHex('f0f1f2f3f4f5f6f7f8f9')!;

      final derivator = HKDFKeyDerivator(SHA256Digest())
        ..init(HkdfParameters(ikm, 42, salt, info));
      final okm = Uint8List(42);
      derivator.deriveKey(null, 0, okm, 0);

      expect(
        VeniceE2eeCrypto.bytesToHex(okm),
        '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
        '34007208d5b887185865',
      );
    });

    test('matches RFC 5869 Test Case 3 (null/zero salt, empty info)', () {
      final ikm = VeniceE2eeCrypto.parseHex(
        '0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b',
      )!;
      final derivator = HKDFKeyDerivator(SHA256Digest())
        ..init(HkdfParameters(ikm, 42, null, Uint8List(0)));
      final okm = Uint8List(42);
      derivator.deriveKey(null, 0, okm, 0);

      expect(
        VeniceE2eeCrypto.bytesToHex(okm),
        '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d'
        '9d201395faa4b61a96c8',
      );
    });

    test('deriveAesKey matches independent RFC 5869 HMAC-SHA256 derivation',
        () {
      // Use private key d = 2 and peer pub = G (private key 1) -> sharedPoint = 2*G
      final priv2 = Uint8List(32)..[31] = 2;
      final domain = ECCurve_secp256k1();
      final pubG = domain.G.getEncoded(false);

      final derived = VeniceE2eeCrypto.deriveAesKey(priv2, pubG);
      final expectedPoint = (domain.G * BigInt.two)!;
      final expectedX = expectedPoint.getEncoded(false).sublist(1, 33);
      final independent = _independentHkdfSha256Venice(expectedX);

      expect(derived, equals(independent));
    });

    test('deriveAesKey is symmetric across ECDH key pairs', () {
      final alice = VeniceE2eeCrypto.generateEphemeralKeyPair();
      final bob = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(() {
        alice.dispose();
        bob.dispose();
      });

      final alicePub = VeniceE2eeCrypto.parseHex(alice.publicKeyHex)!;
      final bobPub = VeniceE2eeCrypto.parseHex(bob.publicKeyHex)!;

      final keyAlice = VeniceE2eeCrypto.deriveAesKey(alice.privateKey, bobPub);
      final keyBob = VeniceE2eeCrypto.deriveAesKey(bob.privateKey, alicePub);

      expect(keyAlice.length, 32);
      expect(keyAlice, equals(keyBob));
    });
  });

  group('Key pairs, hex utilities, validation, and memory wiping', () {
    test('generateEphemeralKeyPair format and dispose zeroFill', () {
      final kp1 = VeniceE2eeCrypto.generateEphemeralKeyPair();
      final kp2 = VeniceE2eeCrypto.generateEphemeralKeyPair();

      expect(kp1.privateKey.length, 32);
      expect(kp1.publicKeyHex.length, 130);
      expect(kp1.publicKeyHex.startsWith('04'), isTrue);
      expect(kp1.publicKeyHex, equals(kp1.publicKeyHex.toLowerCase()));
      expect(kp1.publicKeyHex, isNot(equals(kp2.publicKeyHex)));
      expect(() => VeniceE2eeCrypto.validateClientPubkey(kp1.publicKeyHex),
          returnsNormally);

      expect(kp1.isDisposed, isFalse);
      kp1.dispose();
      expect(kp1.isDisposed, isTrue);
      expect(kp1.privateKey.every((b) => b == 0), isTrue);

      kp2.dispose();
      expect(kp2.privateKey.every((b) => b == 0), isTrue);
    });

    test('generateSecureNonceHex produces 64 lowercase hex chars by default',
        () {
      final nonce1 = VeniceE2eeCrypto.generateSecureNonceHex();
      final nonce2 = VeniceE2eeCrypto.generateSecureNonceHex();

      expect(nonce1.length, 64);
      expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(nonce1), isTrue);
      expect(nonce1, isNot(equals(nonce2)));
      expect(VeniceE2eeCrypto.generateSecureNonceHex(16).length, 32);
    });

    test('parseHex handles optional 0x prefix and rejects odd/invalid hex', () {
      expect(VeniceE2eeCrypto.parseHex('0xdeadbeef'),
          equals(Uint8List.fromList(<int>[0xde, 0xad, 0xbe, 0xef])));
      expect(VeniceE2eeCrypto.parseHex('DEADBEEF'),
          equals(Uint8List.fromList(<int>[0xde, 0xad, 0xbe, 0xef])));
      expect(VeniceE2eeCrypto.parseHex(''), equals(Uint8List(0)));
      expect(VeniceE2eeCrypto.parseHex('abc'), isNull);
      expect(VeniceE2eeCrypto.parseHex('zzzz'), isNull);
    });

    test('parseSecp256k1PublicKey and validateClientPubkey reject invalid keys',
        () {
      final kp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(kp.dispose);

      // 65-byte uncompressed with optional 0x
      expect(VeniceE2eeCrypto.parseSecp256k1PublicKey(kp.publicKeyHex),
          isNotNull);
      expect(VeniceE2eeCrypto.parseSecp256k1PublicKey('0x${kp.publicKeyHex}'),
          isNotNull);
      // 64-byte raw X||Y without 04 prefix
      final raw64 = kp.publicKeyHex.substring(2);
      final parsedFrom64 = VeniceE2eeCrypto.parseSecp256k1PublicKey(raw64);
      expect(parsedFrom64, isNotNull);
      expect(VeniceE2eeCrypto.bytesToHex(parsedFrom64!), kp.publicKeyHex);

      // Off-curve point (x = 1, y = 1: 1^2 != 1^3 + 7)
      final offCurve =
          '04${'00' * 31}01${'00' * 31}01';
      expect(VeniceE2eeCrypto.parseSecp256k1PublicKey(offCurve), isNull);
      expect(() => VeniceE2eeCrypto.validateClientPubkey(offCurve),
          throwsArgumentError);

      // Hybrid prefix 06 with valid X,Y must be rejected
      final hybridPrefix = '06${kp.publicKeyHex.substring(2)}';
      expect(VeniceE2eeCrypto.parseSecp256k1PublicKey(hybridPrefix), isNull);

      // Compressed 33-byte key rejected
      final compressed = '02${kp.publicKeyHex.substring(2, 66)}';
      expect(VeniceE2eeCrypto.parseSecp256k1PublicKey(compressed), isNull);
      expect(() => VeniceE2eeCrypto.validateClientPubkey(compressed),
          throwsArgumentError);

      // 0x prefix rejected by strict validateClientPubkey
      expect(
        () => VeniceE2eeCrypto.validateClientPubkey('0x${kp.publicKeyHex}'),
        throwsArgumentError,
      );

      // Coordinate >= p rejected
      const outOfField =
          '04fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f'
          '0000000000000000000000000000000000000000000000000000000000000001';
      expect(VeniceE2eeCrypto.parseSecp256k1PublicKey(outOfField), isNull);
    });
  });

  group('AES-256-GCM E2EE encryptMessage / decryptChunk', () {
    test('round-trips ASCII, UTF-8/emoji, empty string, and multi-KB text', () {
      final serverKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(serverKp.dispose);

      final samples = <String>[
        'Hello, Venice E2EE!',
        '你好世界 🔐✨ café — résumé 日本語テスト',
        '',
        List<String>.generate(
          200,
          (i) => 'Line $i: Confidential roleplay context with emoji 🎭🔥.\n',
        ).join(),
      ];

      for (final plaintext in samples) {
        final encryptedHex =
            VeniceE2eeCrypto.encryptMessage(plaintext, serverKp.publicKeyHex);
        expect(VeniceE2eeCrypto.isValidEncryptedHex(encryptedHex), isTrue);
        if (plaintext.isEmpty) {
          expect(encryptedHex.length, VeniceE2eeCrypto.minEncryptedHexLength);
        }

        final decrypted =
            VeniceE2eeCrypto.decryptChunk(encryptedHex, serverKp.privateKey);
        expect(decrypted, equals(plaintext));
      }
    });

    test('produces distinct ciphertexts for identical plaintexts', () {
      final serverKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(serverKp.dispose);

      final c1 = VeniceE2eeCrypto.encryptMessage('same text', serverKp.publicKeyHex);
      final c2 = VeniceE2eeCrypto.encryptMessage('same text', serverKp.publicKeyHex);
      expect(c1, isNot(equals(c2)));
    });

    test('rejects invalid model public key on encrypt', () {
      expect(
        () => VeniceE2eeCrypto.encryptMessage(
          'secret',
          '04${'00' * 31}01${'00' * 31}01',
        ),
        throwsArgumentError,
      );
      expect(
        () => VeniceE2eeCrypto.encryptMessage('secret', 'not-hex'),
        throwsArgumentError,
      );
    });

    test('rejects tampered ciphertext, nonce, auth tag, and wrong private key',
        () {
      final serverKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      final otherKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(() {
        serverKp.dispose();
        otherKp.dispose();
      });

      final encryptedHex = VeniceE2eeCrypto.encryptMessage(
        'Top secret payload',
        serverKp.publicKeyHex,
      );
      final raw = VeniceE2eeCrypto.parseHex(encryptedHex)!;

      // 1. Tamper nonce byte (offset 65)
      final badNonce = Uint8List.fromList(raw)..[65] ^= 0x01;
      expect(
        () => VeniceE2eeCrypto.decryptChunk(
          VeniceE2eeCrypto.bytesToHex(badNonce),
          serverKp.privateKey,
        ),
        throwsA(isA<InvalidCipherTextException>()),
      );

      // 2. Tamper ciphertext byte (offset 77)
      final badCipher = Uint8List.fromList(raw)..[77] ^= 0x80;
      expect(
        () => VeniceE2eeCrypto.decryptChunk(
          VeniceE2eeCrypto.bytesToHex(badCipher),
          serverKp.privateKey,
        ),
        throwsA(isA<InvalidCipherTextException>()),
      );

      // 3. Tamper auth tag byte (last byte)
      final badTag = Uint8List.fromList(raw)..[raw.length - 1] ^= 0x01;
      expect(
        () => VeniceE2eeCrypto.decryptChunk(
          VeniceE2eeCrypto.bytesToHex(badTag),
          serverKp.privateKey,
        ),
        throwsA(isA<InvalidCipherTextException>()),
      );

      // 4. Wrong client private key
      expect(
        () => VeniceE2eeCrypto.decryptChunk(encryptedHex, otherKp.privateKey),
        throwsA(isA<InvalidCipherTextException>()),
      );

      // 5. Too short
      expect(
        () => VeniceE2eeCrypto.decryptChunk('04' * 40, serverKp.privateKey),
        throwsFormatException,
      );
    });

    test('isValidEncryptedHex validates length, parity, and hex charset', () {
      expect(VeniceE2eeCrypto.isValidEncryptedHex('a' * 186), isTrue);
      expect(VeniceE2eeCrypto.isValidEncryptedHex('a' * 185), isFalse);
      expect(VeniceE2eeCrypto.isValidEncryptedHex('a' * 187), isFalse);
      expect(VeniceE2eeCrypto.isValidEncryptedHex('g' * 186), isFalse);
    });
  });

  group('Ethereum address derivation & TDX key binding', () {
    test('derives canonical Ethereum address for secp256k1 generator (d = 1)',
        () {
      final domain = ECCurve_secp256k1();
      final gHex = VeniceE2eeCrypto.bytesToHex(domain.G.getEncoded(false));
      // Well-known Ethereum address for private key = 1
      expect(
        VeniceE2eeCrypto.deriveSigningAddressFromKey(gHex),
        '7e5f4552091a69125d5dfcb7b8c2659029395bdf',
      );
    });

    test('verifyKeyBinding matches first 20 bytes of REPORTDATA and rejects mismatches',
        () {
      final kp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(kp.dispose);

      final address =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(kp.publicKeyHex)!;
      final reportData = '$address${'ab' * 44}'; // 64 bytes total

      expect(VeniceE2eeCrypto.verifyKeyBinding(kp.publicKeyHex, reportData),
          isTrue);
      expect(
        VeniceE2eeCrypto.verifyKeyBinding(kp.publicKeyHex, '0x$reportData'),
        isTrue,
      );

      // Wrong address
      final wrongReportData = '${'00' * 20}${'ab' * 44}';
      expect(
        VeniceE2eeCrypto.verifyKeyBinding(kp.publicKeyHex, wrongReportData),
        isFalse,
      );

      // Short report data (< 20 bytes)
      expect(
        VeniceE2eeCrypto.verifyKeyBinding(
          kp.publicKeyHex,
          address.substring(0, 38),
        ),
        isFalse,
      );
    });

    test('verifyNonceBindingMethod verifies raw and sha256 bindings in REPORTDATA[32..64]',
        () {
      final clientNonceHex = VeniceE2eeCrypto.generateSecureNonceHex(32);
      final clientNonceBytes = VeniceE2eeCrypto.parseHex(clientNonceHex)!;
      final prefix32 = '11' * 32;

      // 1. Raw 32-byte clientNonce in REPORTDATA[32..64]
      final rawReportData = '$prefix32$clientNonceHex';
      expect(
        VeniceE2eeCrypto.verifyNonceBindingMethod(clientNonceHex, rawReportData),
        'raw',
      );
      expect(
        VeniceE2eeCrypto.verifyNonceBinding(clientNonceHex, rawReportData),
        isTrue,
      );

      // 2. SHA-256(clientNonceBytes) in REPORTDATA[32..64]
      final sha256OfBytesHex = VeniceE2eeCrypto.bytesToHex(
        VeniceE2eeCrypto.sha256Bytes(clientNonceBytes),
      );
      final shaBytesReportData = '$prefix32$sha256OfBytesHex';
      expect(
        VeniceE2eeCrypto.verifyNonceBindingMethod(
          clientNonceHex,
          shaBytesReportData,
        ),
        'sha256',
      );
      expect(
        VeniceE2eeCrypto.verifyNonceBinding(clientNonceHex, shaBytesReportData),
        isTrue,
      );

      // 3. SHA-256(utf8(clientNonceHex)) in REPORTDATA[32..64]
      final sha256OfUtf8Hex = VeniceE2eeCrypto.bytesToHex(
        VeniceE2eeCrypto.sha256Bytes(
          Uint8List.fromList(utf8.encode(clientNonceHex)),
        ),
      );
      final shaUtf8ReportData = '$prefix32$sha256OfUtf8Hex';
      expect(
        VeniceE2eeCrypto.verifyNonceBindingMethod(
          clientNonceHex,
          shaUtf8ReportData,
        ),
        'sha256',
      );

      // 4. Mismatched / zeroed / truncated REPORTDATA rejected
      final mismatchedReportData = '$prefix32${'00' * 32}';
      expect(
        VeniceE2eeCrypto.verifyNonceBindingMethod(
          clientNonceHex,
          mismatchedReportData,
        ),
        'none',
      );
      expect(
        VeniceE2eeCrypto.verifyNonceBinding(
          clientNonceHex,
          mismatchedReportData,
        ),
        isFalse,
      );
      expect(
        VeniceE2eeCrypto.verifyNonceBinding(clientNonceHex, '11' * 32),
        isFalse,
      );
      expect(
        VeniceE2eeCrypto.verifyNonceBinding('', rawReportData),
        isFalse,
      );
    });
  });

  group('ECDSA P-256 / P-384 and RSA-SHA256 verification helpers', () {
    Uint8List bigIntToFixedBytes(BigInt value, int length) {
      final out = Uint8List(length);
      var v = value;
      for (var i = length - 1; i >= 0; i--) {
        out[i] = (v & BigInt.from(0xff)).toInt();
        v >>= 8;
      }
      return out;
    }

    test('verifyEcdsaP256RawSignature verifies valid P-256 signatures and rejects tampering',
        () {
      final domain = ECCurve_secp256r1();
      final privD = BigInt.parse(
        '4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d',
        radix: 16,
      );
      final pubPoint = (domain.G * privD)!;
      final pubUncompressed = pubPoint.getEncoded(false);
      final pub64 = Uint8List.fromList(pubUncompressed.sublist(1));

      final msg = Uint8List.fromList(utf8.encode('TDX quote header + body'));
      final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
        ..init(true, PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(privD, domain)));
      final ecSig = signer.generateSignature(msg) as ECSignature;
      final sig64 = Uint8List(64)
        ..setRange(0, 32, bigIntToFixedBytes(ecSig.r, 32))
        ..setRange(32, 64, bigIntToFixedBytes(ecSig.s, 32));

      expect(
        VeniceE2eeCrypto.verifyEcdsaP256RawSignature(
          message: msg,
          signature64: sig64,
          publicKey64Or65: pub64,
        ),
        isTrue,
      );
      expect(
        VeniceE2eeCrypto.verifyEcdsaP256RawSignature(
          message: msg,
          signature64: sig64,
          publicKey64Or65: pubUncompressed,
        ),
        isTrue,
      );

      // Tampered message fails
      final tamperedMsg = Uint8List.fromList(msg)..[0] ^= 0x01;
      expect(
        VeniceE2eeCrypto.verifyEcdsaP256RawSignature(
          message: tamperedMsg,
          signature64: sig64,
          publicKey64Or65: pub64,
        ),
        isFalse,
      );

      // Tampered signature fails
      final tamperedSig = Uint8List.fromList(sig64)..[63] ^= 0x01;
      expect(
        VeniceE2eeCrypto.verifyEcdsaP256RawSignature(
          message: msg,
          signature64: tamperedSig,
          publicKey64Or65: pub64,
        ),
        isFalse,
      );

      // Off-curve point rejected
      final badPoint = Uint8List(64)..[31] = 1..[63] = 1;
      expect(
        VeniceE2eeCrypto.verifyEcdsaP256RawSignature(
          message: msg,
          signature64: sig64,
          publicKey64Or65: badPoint,
        ),
        isFalse,
      );
    });

    test('verifyEcdsaP384RawSignature verifies valid P-384 signatures and rejects tampering',
        () {
      final domain = ECCurve_secp384r1();
      final privD = BigInt.parse(
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
        '0123456789abcdef0123456789abcdef',
        radix: 16,
      );
      final pubPoint = (domain.G * privD)!;
      final pub97 = pubPoint.getEncoded(false);

      final msg = Uint8List.fromList(utf8.encode('NVIDIA NRAS JWT header.payload'));
      final signer = ECDSASigner(SHA384Digest(), HMac(SHA384Digest(), 128))
        ..init(true, PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(privD, domain)));
      final ecSig = signer.generateSignature(msg) as ECSignature;
      final sig96 = Uint8List(96)
        ..setRange(0, 48, bigIntToFixedBytes(ecSig.r, 48))
        ..setRange(48, 96, bigIntToFixedBytes(ecSig.s, 48));

      expect(
        VeniceE2eeCrypto.verifyEcdsaP384RawSignature(
          message: msg,
          signature96: sig96,
          publicKey96Or97: pub97,
        ),
        isTrue,
      );

      final tampered = Uint8List.fromList(msg)..[5] ^= 0xff;
      expect(
        VeniceE2eeCrypto.verifyEcdsaP384RawSignature(
          message: tampered,
          signature96: sig96,
          publicKey96Or97: pub97,
        ),
        isFalse,
      );
    });
  });

  group('EIP-191 recoverSignerAddress & verifyResponseSignature', () {
    test('recovers exact signer address for v=27/28, v=0/1, and UTF-8 messages',
        () {
      final signer = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(signer.dispose);

      final expectedAddress =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(signer.publicKeyHex)!;

      // Test multiple nonces to exercise both even (0) and odd (1) y parities.
      final testMessages = <String>[
        'Hello from Venice enclave!',
        'Multibyte UTF-8 response: こんにちは 🌍🔒',
      ];

      for (final msg in testMessages) {
        for (var kSeed = 1; kSeed <= 4; kSeed++) {
          final k = BigInt.from(kSeed * 987654321 + 42);
          final sig27 = _signEip191(
            msg,
            signer.privateKey,
            nonceK: k,
            ethereumVOffset: true,
          );
          final sig0 = _signEip191(
            msg,
            signer.privateKey,
            nonceK: k,
            ethereumVOffset: false,
          );

          expect(
            VeniceE2eeCrypto.recoverSignerAddress(msg, sig27),
            equals(expectedAddress),
          );
          expect(
            VeniceE2eeCrypto.recoverSignerAddress(msg, '0x$sig27'),
            equals(expectedAddress),
          );
          expect(
            VeniceE2eeCrypto.recoverSignerAddress(msg, sig0),
            equals(expectedAddress),
          );
        }
      }
    });

    test('recoverSignerAddress returns null on invalid signatures', () {
      expect(VeniceE2eeCrypto.recoverSignerAddress('msg', 'deadbeef'), isNull);
      expect(
        VeniceE2eeCrypto.recoverSignerAddress('msg', '${'00' * 64}1b'),
        isNull,
      ); // r = 0, s = 0
      expect(
        VeniceE2eeCrypto.recoverSignerAddress('msg', '${'11' * 64}1d'),
        isNull,
      ); // v = 29 -> invalid
    });

    test('verifyResponseSignature supports direct content mode', () {
      final signer = VeniceE2eeCrypto.generateEphemeralKeyPair();
      final other = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(() {
        signer.dispose();
        other.dispose();
      });

      final signerAddr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(signer.publicKeyHex)!;
      final otherAddr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(other.publicKeyHex)!;
      const reply = 'Verified enclave reply.';
      final sig = _signEip191(reply, signer.privateKey);

      final ok = VeniceE2eeCrypto.verifyResponseSignature(
        signedText: reply,
        signatureHex: sig,
        expectedSigningAddress: '0x${signerAddr.toUpperCase()}',
        expectedContent: reply,
        requestId: 'chatcmpl-123',
      );
      expect(ok.verified, isTrue);
      expect(ok.recoveredAddress, equals(signerAddr));
      expect(ok.error, isNull);

      final tampered = VeniceE2eeCrypto.verifyResponseSignature(
        signedText: reply,
        signatureHex: sig,
        expectedSigningAddress: signerAddr,
        expectedContent: 'Different content',
        requestId: 'chatcmpl-123',
      );
      expect(tampered.verified, isFalse);
      expect(tampered.error, contains('does not match expected content'));

      final wrongSigner = VeniceE2eeCrypto.verifyResponseSignature(
        signedText: reply,
        signatureHex: sig,
        expectedSigningAddress: otherAddr,
        expectedContent: reply,
        requestId: 'chatcmpl-123',
      );
      expect(wrongSigner.verified, isFalse);
      expect(wrongSigner.error, contains('does not match expected'));
    });

    test('verifyResponseSignature supports sha256(req):sha256(resp) hash mode',
        () {
      final signer = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(signer.dispose);

      final signerAddr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(signer.publicKeyHex)!;
      const reqBody = '{"model":"e2ee-qwen3","messages":[]}';
      const respBody = '{"id":"chatcmpl-456","choices":[]}';
      final signedHashPair =
          '${dart_crypto.sha256.convert(utf8.encode(reqBody))}:'
          '${dart_crypto.sha256.convert(utf8.encode(respBody))}';
      final sig = _signEip191(signedHashPair, signer.privateKey);

      final ok = VeniceE2eeCrypto.verifyResponseSignature(
        signedText: signedHashPair,
        signatureHex: sig,
        expectedSigningAddress: signerAddr,
        expectedContent: respBody,
        expectedRequest: reqBody,
        requestId: 'chatcmpl-456',
      );
      expect(ok.verified, isTrue);
      expect(ok.error, isNull);

      final badHash = VeniceE2eeCrypto.verifyResponseSignature(
        signedText: signedHashPair,
        signatureHex: sig,
        expectedSigningAddress: signerAddr,
        expectedContent: respBody,
        expectedRequest: '{"tampered":true}',
        requestId: 'chatcmpl-456',
      );
      expect(badHash.verified, isFalse);
      expect(badHash.error, contains('Signed hashes do not match'));
    });
  });
}
