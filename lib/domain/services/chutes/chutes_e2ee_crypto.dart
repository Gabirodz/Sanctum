import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:native_tavern/domain/models/chutes_e2ee.dart';
import 'package:pointycastle/export.dart'
    show HKDFKeyDerivator, HkdfParameters, SHA256Digest;
import 'package:pqcrypto/pqcrypto.dart';

const chutesKemCiphertextBytes = 1088;
const chutesAeadNonceBytes = 12;
const chutesTagBytes = 16;
const chutesMaxResponseBytes = 16 * 1024 * 1024;

final _kem = PqcKem.kyber768;
final _aead = Chacha20.poly1305Aead();

class ChutesE2eeSession {
  final Uint8List _responsePublicKey;
  final Uint8List _responseSecretKey;

  ChutesE2eeSession._(this._responsePublicKey, this._responseSecretKey);

  factory ChutesE2eeSession() {
    final (publicKey, secretKey) = _kem.generateKeyPair();
    return ChutesE2eeSession._(publicKey, secretKey);
  }

  Future<Uint8List> sealRequest(
    Map<String, dynamic> payload,
    Uint8List instanceKey,
  ) async {
    final (kemCiphertext, sharedSecret) = _kem.encapsulate(instanceKey);
    final key = _deriveKey(sharedSecret, kemCiphertext, 'e2e-req-v1');
    Uint8List? compressed;
    try {
      final request = {
        ...payload,
        'e2e_response_pk': base64Encode(_responsePublicKey)
      };
      compressed =
          Uint8List.fromList(gzip.encode(utf8.encode(jsonEncode(request))));
      final sealed = await _aead.encrypt(compressed, secretKey: key);
      return (BytesBuilder(copy: false)
            ..add(kemCiphertext)
            ..add(sealed.nonce)
            ..add(sealed.cipherText)
            ..add(sealed.mac.bytes))
          .takeBytes();
    } finally {
      key.destroy();
      if (compressed != null) compressed.fillRange(0, compressed.length, 0);
    }
  }

  Future<Map<String, dynamic>> openResponse(Uint8List response) async {
    if (response.length <
        chutesKemCiphertextBytes + chutesAeadNonceBytes + chutesTagBytes) {
      throw const FormatException('Truncated Chutes response envelope');
    }
    final kemCiphertext =
        Uint8List.sublistView(response, 0, chutesKemCiphertextBytes);
    final key = _openKey(kemCiphertext, 'e2e-resp-v1');
    List<int>? compressed;
    Uint8List? plaintext;
    try {
      compressed = await _openFrame(
        Uint8List.sublistView(response, chutesKemCiphertextBytes),
        key,
      );
      final sink = _BoundedBytes();
      gzip.decoder.startChunkedConversion(sink)
        ..add(compressed)
        ..close();
      plaintext = sink.buffer.takeBytes();
      return decodeChutesObject(utf8.decode(plaintext));
    } finally {
      key.destroy();
      compressed?.fillRange(0, compressed.length, 0);
      plaintext?.fillRange(0, plaintext.length, 0);
    }
  }

  ChutesStreamDecryptor openStream(Uint8List kemCiphertext) {
    return ChutesStreamDecryptor._(_openKey(kemCiphertext, 'e2e-stream-v1'));
  }

  SecretKeyData _openKey(Uint8List kemCiphertext, String purpose) {
    if (kemCiphertext.length != chutesKemCiphertextBytes) {
      throw const FormatException('Invalid Chutes encapsulated key');
    }
    return _deriveKey(
      _kem.decapsulate(_responseSecretKey, kemCiphertext),
      kemCiphertext,
      purpose,
    );
  }

  void dispose() =>
      _responseSecretKey.fillRange(0, _responseSecretKey.length, 0);
}

class ChutesStreamDecryptor {
  final SecretKeyData _key;
  final _seenNonces = <String>{};

  ChutesStreamDecryptor._(this._key);

  Future<String> decrypt(Uint8List frame) async {
    if (frame.length < chutesAeadNonceBytes + chutesTagBytes) {
      throw const FormatException('Truncated Chutes streaming envelope');
    }
    final nonce =
        base64Encode(Uint8List.sublistView(frame, 0, chutesAeadNonceBytes));
    if (!_seenNonces.add(nonce)) {
      throw const FormatException('Repeated Chutes stream nonce');
    }
    final plaintext = await _openFrame(frame, _key);
    try {
      return utf8.decode(plaintext);
    } finally {
      plaintext.fillRange(0, plaintext.length, 0);
    }
  }

  void dispose() => _key.destroy();
}

SecretKeyData _deriveKey(
    Uint8List sharedSecret, Uint8List ciphertext, String purpose) {
  try {
    final hkdf = HKDFKeyDerivator(SHA256Digest())
      ..init(HkdfParameters(
        sharedSecret,
        32,
        Uint8List.sublistView(ciphertext, 0, 16),
        Uint8List.fromList(ascii.encode(purpose)),
      ));
    final output = Uint8List(32);
    hkdf.deriveKey(null, 0, output, 0);
    return SecretKeyData(output, overwriteWhenDestroyed: true);
  } finally {
    sharedSecret.fillRange(0, sharedSecret.length, 0);
  }
}

Future<List<int>> _openFrame(Uint8List frame, SecretKeyData key) async {
  final tagOffset = frame.length - chutesTagBytes;
  return _aead.decrypt(
    SecretBox(
      Uint8List.sublistView(frame, chutesAeadNonceBytes, tagOffset),
      nonce: Uint8List.sublistView(frame, 0, chutesAeadNonceBytes),
      mac: Mac(Uint8List.sublistView(frame, tagOffset)),
    ),
    secretKey: key,
  );
}

Map<String, dynamic> decodeChutesObject(String text) {
  final decoded = jsonDecode(text);
  if (decoded is! Map<String, dynamic>) {
    throw const FormatException('Expected a Chutes JSON object');
  }
  return decoded;
}

class _BoundedBytes implements Sink<List<int>> {
  final buffer = BytesBuilder();

  @override
  void add(List<int> chunk) {
    if (buffer.length + chunk.length > chutesMaxResponseBytes) {
      throw const ChutesE2eeSecurityException(
        'response_too_large',
        'The decrypted Chutes response exceeded the size limit.',
      );
    }
    buffer.add(chunk);
  }

  @override
  void close() {}
}
