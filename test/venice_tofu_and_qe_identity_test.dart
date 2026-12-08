import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as dart_crypto;
import 'package:dio/dio.dart';
import 'package:drift/native.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
import 'package:native_tavern/domain/services/venice/venice_tee_service.dart';
import 'package:native_tavern/domain/services/venice/venice_tofu_pin_store.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/providers/venice_security_providers.dart';
import 'package:native_tavern/presentation/theme/app_theme.dart';
import 'package:native_tavern/presentation/widgets/chat/venice_security_inspector_sheet.dart';
import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';

Uint8List _bigIntToFixedBytes(BigInt value, int length) {
  final out = Uint8List(length);
  var v = value;
  for (var i = length - 1; i >= 0; i--) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return out;
}

class _TestEcKey {
  final ECDomainParameters domain;
  final BigInt d;
  final Uint8List uncompressedPub;
  final Uint8List rawXY;

  _TestEcKey(this.domain, this.d)
      : uncompressedPub = (domain.G * d)!.getEncoded(false),
        rawXY =
            Uint8List.fromList((domain.G * d)!.getEncoded(false).sublist(1));
}

_TestEcKey _p256Key(int seed) {
  final domain = ECCurve_secp256r1();
  final d = BigInt.parse(
    '700000000000000000000000000000000000000000000000000000000000000$seed',
    radix: 16,
  );
  return _TestEcKey(domain, d);
}

Uint8List _signEcdsaRaw(
  Uint8List message,
  _TestEcKey key, {
  required Digest digest,
  required int blockLength,
  required int coordBytes,
}) {
  final signer = ECDSASigner(digest, HMac(digest, blockLength))
    ..init(
      true,
      PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(key.d, key.domain)),
    );
  final sig = signer.generateSignature(message) as ECSignature;
  return Uint8List(coordBytes * 2)
    ..setRange(0, coordBytes, _bigIntToFixedBytes(sig.r, coordBytes))
    ..setRange(
      coordBytes,
      coordBytes * 2,
      _bigIntToFixedBytes(sig.s, coordBytes),
    );
}

Uint8List _signEcdsaP256Der(Uint8List message, _TestEcKey key) {
  final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
    ..init(
      true,
      PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(key.d, key.domain)),
    );
  final sig = signer.generateSignature(message) as ECSignature;
  return ASN1Sequence(
    elements: <ASN1Object>[ASN1Integer(sig.r), ASN1Integer(sig.s)],
  ).encode();
}

ASN1Sequence _cnName(String cn) => ASN1Sequence(
      elements: <ASN1Object>[
        ASN1Set(
          elements: <ASN1Object>[
            ASN1Sequence(
              elements: <ASN1Object>[
                ASN1ObjectIdentifier(<int>[2, 5, 4, 3]),
                ASN1PrintableString(stringValue: cn),
              ],
            ),
          ],
        ),
      ],
    );

ASN1Object _asn1Explicit(int tag, ASN1Object inner) =>
    ASN1Object(tag: tag)..valueBytes = inner.encode();

Uint8List _buildP256CertDer({
  required int serial,
  required String issuerCn,
  required String subjectCn,
  required _TestEcKey subjectKey,
  required _TestEcKey issuerKey,
  required bool isCa,
}) {
  final sigAlg = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[1, 2, 840, 10045, 4, 3, 2]),
    ],
  );
  final spki = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1Sequence(
        elements: <ASN1Object>[
          ASN1ObjectIdentifier(<int>[1, 2, 840, 10045, 2, 1]),
          ASN1ObjectIdentifier(<int>[1, 2, 840, 10045, 3, 1, 7]),
        ],
      ),
      ASN1BitString(stringValues: subjectKey.uncompressedPub),
    ],
  );
  final basicConstraints = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[2, 5, 29, 19]),
      ASN1Boolean(true),
      ASN1OctetString(
        octets: ASN1Sequence(
          elements: <ASN1Object>[if (isCa) ASN1Boolean(true)],
        ).encode(),
      ),
    ],
  );
  final keyUsage = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[2, 5, 29, 15]),
      ASN1Boolean(true),
      ASN1OctetString(
        octets: (ASN1BitString(stringValues: <int>[isCa ? 0x06 : 0x80])
              ..unusedbits = 0)
            .encode(),
      ),
    ],
  );
  final tbs = ASN1Sequence(
    elements: <ASN1Object>[
      _asn1Explicit(0xA0, ASN1Integer(BigInt.from(2))),
      ASN1Integer(BigInt.from(serial)),
      sigAlg,
      _cnName(issuerCn),
      ASN1Sequence(
        elements: <ASN1Object>[
          ASN1UtcTime(DateTime.utc(2025, 1, 1)),
          ASN1UtcTime(DateTime.utc(2030, 1, 1)),
        ],
      ),
      _cnName(subjectCn),
      spki,
      _asn1Explicit(
        0xA3,
        ASN1Sequence(elements: <ASN1Object>[basicConstraints, keyUsage]),
      ),
    ],
  );
  final sigDer = _signEcdsaP256Der(tbs.encode(), issuerKey);
  return ASN1Sequence(
    elements: <ASN1Object>[tbs, sigAlg, ASN1BitString(stringValues: sigDer)],
  ).encode();
}

String _derToPem(Uint8List der) =>
    '-----BEGIN CERTIFICATE-----\n${base64.encode(der)}\n-----END CERTIFICATE-----\n';

({Uint8List quoteBytes, String rootFingerprint}) _buildTdxQuote({
  required String signingAddressHex,
  required String clientNonceHex,
  int mrtdByte = 0x44,
  int rtmr0Byte = 0x55,
  int rtmr1Byte = 0x66,
  int rtmr2Byte = 0x77,
  int rtmr3Byte = 0x88,
  String? qeMrSignerHex,
  int qeIsvProdId = VeniceTeeService.intelTdxQeIsvProdId,
  int qeIsvSvn = VeniceTeeService.intelTdxQeLatestIsvSvn,
  int reportDataPaddingByte = 0x00,
}) {
  const headerSize = 48;
  const bodySize = 584;
  final attKey = _p256Key(7);
  final rootKey = _p256Key(1);
  final leafKey = _p256Key(2);

  final rootDer = _buildP256CertDer(
    serial: 1,
    issuerCn: 'Test Intel Root CA',
    subjectCn: 'Test Intel Root CA',
    subjectKey: rootKey,
    issuerKey: rootKey,
    isCa: true,
  );
  final leafDer = _buildP256CertDer(
    serial: 2,
    issuerCn: 'Test Intel Root CA',
    subjectCn: 'Test Intel PCK Leaf',
    subjectKey: leafKey,
    issuerKey: rootKey,
    isCa: false,
  );
  final rootFingerprint =
      VeniceE2eeCrypto.bytesToHex(VeniceE2eeCrypto.sha256Bytes(rootDer));

  final qeAuthData = Uint8List.fromList(utf8.encode('qe-auth-tofu'));
  final qeReport = Uint8List(384);
  final qeView = ByteData.sublistView(qeReport);
  final mrSignerBytes = VeniceE2eeCrypto.parseHex(
    qeMrSignerHex ?? VeniceTeeService.intelTdxQeMrSigner,
  )!;
  qeReport.setRange(128, 160, mrSignerBytes);
  qeView.setUint16(256, qeIsvProdId, Endian.little);
  qeView.setUint16(258, qeIsvSvn, Endian.little);

  final binding = VeniceE2eeCrypto.sha256Bytes(
    Uint8List.fromList(<int>[...attKey.rawXY, ...qeAuthData]),
  );
  qeReport.setRange(320, 352, binding);
  final qeSig = _signEcdsaRaw(
    qeReport,
    leafKey,
    digest: SHA256Digest(),
    blockLength: 64,
    coordBytes: 32,
  );
  final pemBytes = Uint8List.fromList(
    utf8.encode('${_derToPem(leafDer)}${_derToPem(rootDer)}'),
  );

  final certData =
      Uint8List(384 + 64 + 2 + qeAuthData.length + 2 + 4 + pemBytes.length);
  final cv = ByteData.sublistView(certData);
  certData.setRange(0, 384, qeReport);
  certData.setRange(384, 448, qeSig);
  cv.setUint16(448, qeAuthData.length, Endian.little);
  certData.setRange(450, 450 + qeAuthData.length, qeAuthData);
  final off = 450 + qeAuthData.length;
  cv.setUint16(off, 5, Endian.little);
  cv.setUint32(off + 2, pemBytes.length, Endian.little);
  certData.setRange(off + 6, off + 6 + pemBytes.length, pemBytes);

  final sigLength = 134 + certData.length;
  final totalSize = headerSize + bodySize + 4 + sigLength;
  final bytes = Uint8List(totalSize);
  final view = ByteData.sublistView(bytes);

  view.setUint16(0, 4, Endian.little);
  view.setUint16(2, 2, Endian.little);
  view.setUint32(4, 0x81, Endian.little);

  bytes.fillRange(headerSize + 0, headerSize + 16, 0x11);
  bytes.fillRange(headerSize + 16, headerSize + 64, 0x22);
  bytes.fillRange(headerSize + 64, headerSize + 112, 0x33);
  bytes[headerSize + 120] = 0x00;
  bytes.fillRange(headerSize + 136, headerSize + 184, mrtdByte);
  bytes.fillRange(headerSize + 328, headerSize + 376, rtmr0Byte);
  bytes.fillRange(headerSize + 376, headerSize + 424, rtmr1Byte);
  bytes.fillRange(headerSize + 424, headerSize + 472, rtmr2Byte);
  bytes.fillRange(headerSize + 472, headerSize + 520, rtmr3Byte);

  final addrBytes = VeniceE2eeCrypto.parseHex(signingAddressHex)!;
  bytes.setRange(
    headerSize + 520,
    headerSize + 520 + addrBytes.length,
    addrBytes,
  );
  if (reportDataPaddingByte != 0x00) {
    bytes.fillRange(headerSize + 540, headerSize + 552, reportDataPaddingByte);
  }
  final nonceBytes = VeniceE2eeCrypto.parseHex(clientNonceHex);
  if (nonceBytes != null && nonceBytes.length == 32) {
    bytes.setRange(headerSize + 552, headerSize + 584, nonceBytes);
  }

  const sigLenOffset = headerSize + bodySize;
  view.setUint32(sigLenOffset, sigLength, Endian.little);
  const sigOffset = sigLenOffset + 4;
  final quoteSig = _signEcdsaRaw(
    Uint8List.fromList(bytes.sublist(0, sigLenOffset)),
    attKey,
    digest: SHA256Digest(),
    blockLength: 64,
    coordBytes: 32,
  );
  bytes.setRange(sigOffset, sigOffset + 64, quoteSig);
  bytes.setRange(sigOffset + 64, sigOffset + 128, attKey.rawXY);
  view.setUint16(sigOffset + 128, 6, Endian.little);
  view.setUint32(sigOffset + 130, certData.length, Endian.little);
  bytes.setRange(sigOffset + 134, sigOffset + 134 + certData.length, certData);

  return (quoteBytes: bytes, rootFingerprint: rootFingerprint);
}

String _signEip191(String message, Uint8List privateKeyBytes) {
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
  final e = bytesToBigInt(VeniceE2eeCrypto.keccak256(prefixed)) % n;

  final k = BigInt.parse(
    '5534567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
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

  final sig = Uint8List(65)
    ..setRange(0, 32, _bigIntToFixedBytes(r, 32))
    ..setRange(32, 64, _bigIntToFixedBytes(s, 32))
    ..[64] = 27 + parity;
  return VeniceE2eeCrypto.bytesToHex(sig);
}

enum _SigCoverageMode { contentOnly, rawSseResponse, combinedReasoningAndContent }

class _ConfigurableVeniceAdapter implements HttpClientAdapter {
  final VeniceEphemeralKeyPair enclaveKp;
  late final String enclaveAddress;
  late final String rootFingerprint;

  int mrtdByte = 0x44;
  int rtmr1Byte = 0x66;
  bool bindWrongKeyAddressInQuote = false;
  String? fixedCompletionId;
  List<String> reasoningChunks = <String>[];
  List<String> contentChunks = <String>['Hello from Venice enclave!'];
  _SigCoverageMode sigCoverageMode = _SigCoverageMode.contentOnly;

  int attestationRequests = 0;
  int chatCompletionRequests = 0;
  String _lastWireBody = '';
  String _lastRawSseBody = '';

  _ConfigurableVeniceAdapter()
      : enclaveKp = VeniceEphemeralKeyPair(
          privateKey: Uint8List(32)..[31] = 0x29,
          publicKeyHex: VeniceE2eeCrypto.bytesToHex(
            (ECCurve_secp256k1().G * BigInt.from(0x29))!.getEncoded(false),
          ),
        ) {
    enclaveAddress =
        VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp.publicKeyHex)!;
    rootFingerprint = _buildTdxQuote(
      signingAddressHex: enclaveAddress,
      clientNonceHex: 'aa' * 32,
    ).rootFingerprint;
  }

  void dispose() => enclaveKp.dispose();

  ResponseBody _json(Object body, {int statusCode = 200}) {
    return ResponseBody.fromString(
      jsonEncode(body),
      statusCode,
      headers: const <String, List<String>>{
        Headers.contentTypeHeader: <String>[Headers.jsonContentType],
      },
    );
  }

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    String? rawBody;
    if (requestStream != null) {
      final chunks = await requestStream.toList();
      rawBody = utf8.decode(chunks.expand((b) => b).toList());
    } else if (options.data != null) {
      rawBody = options.data is String
          ? options.data as String
          : jsonEncode(options.data);
    }

    final path = options.uri.path;
    if (path.endsWith('/models')) {
      return _json(<String, dynamic>{
        'data': <Map<String, dynamic>>[
          <String, dynamic>{
            'id': 'e2ee-qwen3-6-35b-a3b',
            'model_spec': <String, dynamic>{
              'privacy': 'private',
              'capabilities': <String, dynamic>{
                'supportsE2EE': true,
                'supportsTeeAttestation': true,
                'supportsReasoning': true,
              },
            },
          },
        ],
      });
    }

    if (path.endsWith('/tee/attestation')) {
      attestationRequests++;
      final nonce = options.queryParameters['nonce']?.toString() ?? '';
      final model = options.queryParameters['model']?.toString() ?? '';
      final quoteAddr = bindWrongKeyAddressInQuote
          ? ('11' * 20)
          : enclaveAddress;
      final built = _buildTdxQuote(
        signingAddressHex: quoteAddr,
        clientNonceHex: nonce,
        mrtdByte: mrtdByte,
        rtmr1Byte: rtmr1Byte,
      );
      return _json(<String, dynamic>{
        'verified': true,
        'nonce': nonce,
        'model': model,
        'tee_provider': 'phala-tdx',
        'signing_key': enclaveKp.publicKeyHex,
        'signing_address': '0x$enclaveAddress',
        'intel_quote': base64.encode(built.quoteBytes),
      });
    }

    if (path.endsWith('/chat/completions')) {
      chatCompletionRequests++;
      _lastWireBody = rawBody ?? '';
      final clientPub =
          options.headers['X-Venice-TEE-Client-Pub-Key']?.toString() ?? '';
      final sse = StringBuffer();
      final completionId = fixedCompletionId ?? 'chatcmpl-s16-$chatCompletionRequests';
      for (final r in reasoningChunks) {
        final enc = VeniceE2eeCrypto.encryptMessage(r, clientPub);
        sse.writeln(
          'data: ${jsonEncode(<String, dynamic>{
            'id': completionId,
            'choices': <Map<String, dynamic>>[
              <String, dynamic>{
                'delta': <String, dynamic>{'reasoning_content': enc},
              },
            ],
          })}',
        );
      }
      for (final c in contentChunks) {
        final enc = VeniceE2eeCrypto.encryptMessage(c, clientPub);
        sse.writeln(
          'data: ${jsonEncode(<String, dynamic>{
            'id': completionId,
            'choices': <Map<String, dynamic>>[
              <String, dynamic>{
                'delta': <String, dynamic>{'content': enc},
              },
            ],
          })}',
        );
      }
      sse.writeln('data: [DONE]');
      _lastRawSseBody = sse.toString();
      return ResponseBody.fromString(
        _lastRawSseBody,
        200,
        headers: const <String, List<String>>{
          Headers.contentTypeHeader: <String>['text/event-stream'],
        },
      );
    }

    if (path.endsWith('/tee/signature')) {
      final reqHash =
          dart_crypto.sha256.convert(utf8.encode(_lastWireBody)).toString();
      final String responsePayload;
      switch (sigCoverageMode) {
        case _SigCoverageMode.contentOnly:
          responsePayload = contentChunks.join();
        case _SigCoverageMode.rawSseResponse:
          responsePayload = _lastRawSseBody;
        case _SigCoverageMode.combinedReasoningAndContent:
          responsePayload = '${reasoningChunks.join()}${contentChunks.join()}';
      }
      final respHash =
          dart_crypto.sha256.convert(utf8.encode(responsePayload)).toString();
      final signedText = '$reqHash:$respHash';
      final sig = _signEip191(signedText, enclaveKp.privateKey);
      return _json(<String, dynamic>{
        'text': signedText,
        'signature': sig,
        'signing_address': '0x$enclaveAddress',
      });
    }

    return _json(<String, dynamic>{'error': 'not found'}, statusCode: 404);
  }

  @override
  void close({bool force = false}) {}
}

const _veniceConfig = LLMConfig(
  provider: LLMProvider.venice,
  model: 'e2ee-qwen3-6-35b-a3b',
  apiKey: 'venice-test-key',
  apiUrl: 'https://api.venice.ai/api/v1',
);

void main() {
  final testNow = DateTime.utc(2026, 6, 1);

  group('S6 Part 1 — Official Intel TD_QE identity enforcement', () {
    late VeniceEphemeralKeyPair enclaveKp;
    late String enclaveAddr;
    late String nonceHex;

    setUp(() {
      enclaveKp = VeniceEphemeralKeyPair(
        privateKey: Uint8List(32)..[31] = 0x17,
        publicKeyHex: VeniceE2eeCrypto.bytesToHex(
          (ECCurve_secp256k1().G * BigInt.from(0x17))!.getEncoded(false),
        ),
      );
      enclaveAddr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp.publicKeyHex)!;
      nonceHex = VeniceE2eeCrypto.generateSecureNonceHex(32);
    });

    tearDown(() => enclaveKp.dispose());

    VeniceAttestationResult buildResult(Uint8List quoteBytes) {
      final quoteB64 = base64.encode(quoteBytes);
      return VeniceAttestationResult(
        serverVerified: true,
        nonce: nonceHex,
        clientNonce: nonceHex,
        attestedModel: 'e2ee-qwen3-6-35b-a3b',
        signingKey: enclaveKp.publicKeyHex,
        signingAddress: '0x$enclaveAddr',
        intelQuote: quoteB64,
        parsedTdxQuote: VeniceTeeService.parseTdxQuote(
          quoteB64,
          verificationTime: testNow,
        ),
        fetchedAt: testNow,
      );
    }

    test('exposes official Intel PCS TD_QE constants and defaultIntelQe policy',
        () {
      expect(
        VeniceTeeService.intelTdxQeMrSigner,
        'dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5',
      );
      expect(VeniceTeeService.intelTdxQeIsvProdId, 2);
      expect(VeniceTeeService.intelTdxQeMinIsvSvn, 1);
      expect(VeniceTeeService.intelTdxQeLatestIsvSvn, 4);

      const policy = VeniceAttestationPinPolicy.defaultIntelQe;
      expect(policy.hasQeIdentityPolicy, isTrue);
      expect(
        policy.allowedQeMrSigners,
        contains(VeniceTeeService.intelTdxQeMrSigner),
      );
      expect(policy.expectedQeIsvProdId, 2);
      expect(policy.minQeIsvSvn, 1);
    });

    test('defaultIntelQe accepts official TD_QE (SVN 4 and SVN 1) and rejects bad MRSIGNER, ISVPRODID, or SVN 0',
        () {
      // 1. Official Intel TD_QE MRSIGNER + ISVPRODID=2 + ISVSVN=4 -> PASS
      final validLatest = _buildTdxQuote(
        signingAddressHex: enclaveAddr,
        clientNonceHex: nonceHex,
        qeMrSignerHex: VeniceTeeService.intelTdxQeMrSigner,
        qeIsvProdId: 2,
        qeIsvSvn: 4,
      );
      final evalLatest = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildResult(validLatest.quoteBytes),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validLatest.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: VeniceAttestationPinPolicy.defaultIntelQe,
      );
      expect(evalLatest.passed, isTrue);
      expect(evalLatest.qeIdentityVerified, isTrue);

      // 2. Older production host with ISVSVN=1 -> PASS (backward compatible)
      final validOlderSvn = _buildTdxQuote(
        signingAddressHex: enclaveAddr,
        clientNonceHex: nonceHex,
        qeMrSignerHex: VeniceTeeService.intelTdxQeMrSigner,
        qeIsvProdId: 2,
        qeIsvSvn: 1,
      );
      final evalOlder = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildResult(validOlderSvn.quoteBytes),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validOlderSvn.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: VeniceAttestationPinPolicy.defaultIntelQe,
      );
      expect(evalOlder.passed, isTrue);
      expect(evalOlder.qeIdentityVerified, isTrue);

      // 3. Wrong MRSIGNER -> FAIL CLOSED
      final wrongMrSigner = _buildTdxQuote(
        signingAddressHex: enclaveAddr,
        clientNonceHex: nonceHex,
        qeMrSignerHex: 'aa' * 32,
        qeIsvProdId: 2,
        qeIsvSvn: 4,
      );
      final evalWrongSigner = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildResult(wrongMrSigner.quoteBytes),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{wrongMrSigner.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: VeniceAttestationPinPolicy.defaultIntelQe,
      );
      expect(evalWrongSigner.passed, isFalse);
      expect(evalWrongSigner.qeIdentityVerified, isFalse);
      expect(evalWrongSigner.failures.join(' '), contains('MRSIGNER'));

      // 4. Wrong ISVPRODID (e.g. 1 instead of 2) -> FAIL CLOSED
      final wrongProdId = _buildTdxQuote(
        signingAddressHex: enclaveAddr,
        clientNonceHex: nonceHex,
        qeMrSignerHex: VeniceTeeService.intelTdxQeMrSigner,
        qeIsvProdId: 1,
        qeIsvSvn: 4,
      );
      final evalWrongProdId = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildResult(wrongProdId.quoteBytes),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{wrongProdId.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: VeniceAttestationPinPolicy.defaultIntelQe,
      );
      expect(evalWrongProdId.passed, isFalse);
      expect(evalWrongProdId.qeIdentityVerified, isFalse);
      expect(evalWrongProdId.failures.join(' '), contains('ISVPRODID'));

      // 5. Uninitialized ISVSVN == 0 -> FAIL CLOSED
      final zeroSvn = _buildTdxQuote(
        signingAddressHex: enclaveAddr,
        clientNonceHex: nonceHex,
        qeMrSignerHex: VeniceTeeService.intelTdxQeMrSigner,
        qeIsvProdId: 2,
        qeIsvSvn: 0,
      );
      final evalZeroSvn = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildResult(zeroSvn.quoteBytes),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{zeroSvn.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: VeniceAttestationPinPolicy.defaultIntelQe,
      );
      expect(evalZeroSvn.passed, isFalse);
      expect(evalZeroSvn.qeIdentityVerified, isFalse);
      expect(evalZeroSvn.failures.join(' '), contains('ISVSVN'));
    });

    test('production default (trustedRootFingerprints == null) automatically enforces Intel TD_QE identity',
        () {
      // Wrong QE identity with default production policy (unpinned + null trustedRootFingerprints)
      final badQe = _buildTdxQuote(
        signingAddressHex: enclaveAddr,
        clientNonceHex: nonceHex,
        qeMrSignerHex: 'bb' * 32,
        qeIsvProdId: 9,
        qeIsvSvn: 0,
      );
      final evalE2eeBad = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildResult(badQe.quoteBytes),
        'e2ee-qwen3-6-35b-a3b',
        verificationTime: testNow,
      );
      expect(evalE2eeBad.passed, isFalse);
      expect(evalE2eeBad.qeIdentityVerified, isFalse);
      expect(evalE2eeBad.failures.join(' '), contains('MRSIGNER'));
      expect(evalE2eeBad.failures.join(' '), contains('ISVPRODID'));
      expect(evalE2eeBad.failures.join(' '), contains('ISVSVN'));

      // TEE-only policy also auto-enforces Intel TD_QE when trustedRootFingerprints == null
      final evalTeeBad = VeniceTeeService.evaluateTeeAttestationPolicy(
        buildResult(badQe.quoteBytes),
        'e2ee-qwen3-6-35b-a3b',
        verificationTime: testNow,
      );
      expect(evalTeeBad.passed, isFalse);
      expect(evalTeeBad.qeIdentityVerified, isFalse);
      expect(evalTeeBad.failures.join(' '), contains('MRSIGNER'));

      // Matching Intel TD_QE identity sets qeIdentityVerified == true even before root check
      final goodQe = _buildTdxQuote(
        signingAddressHex: enclaveAddr,
        clientNonceHex: nonceHex,
        qeMrSignerHex: VeniceTeeService.intelTdxQeMrSigner,
        qeIsvProdId: 2,
        qeIsvSvn: 4,
      );
      final evalGoodQe = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildResult(goodQe.quoteBytes),
        'e2ee-qwen3-6-35b-a3b',
        verificationTime: testNow,
      );
      expect(evalGoodQe.qeIdentityVerified, isTrue);
      // Fails only because synthetic root isn't the real Intel SGX Root CA.
      expect(evalGoodQe.pckCertChainVerified, isFalse);
      expect(evalGoodQe.failures.join(' '), isNot(contains('MRSIGNER')));
    });
  });

  group('T-6 — REPORTDATA[20..32] zero-padding enforcement', () {
    test('rejects non-zero bytes in REPORTDATA[20..32] even when address and nonce match',
        () {
      final kp = VeniceEphemeralKeyPair(
        privateKey: Uint8List(32)..[31] = 0x19,
        publicKeyHex: VeniceE2eeCrypto.bytesToHex(
          (ECCurve_secp256k1().G * BigInt.from(0x19))!.getEncoded(false),
        ),
      );
      addTearDown(kp.dispose);
      final addr = VeniceE2eeCrypto.deriveSigningAddressFromKey(kp.publicKeyHex)!;
      final nonce = VeniceE2eeCrypto.generateSecureNonceHex(32);

      // Valid zero padding -> PASS
      final cleanQuote = _buildTdxQuote(
        signingAddressHex: addr,
        clientNonceHex: nonce,
        reportDataPaddingByte: 0x00,
      );
      final cleanAtt = VeniceAttestationResult(
        serverVerified: true,
        nonce: nonce,
        clientNonce: nonce,
        attestedModel: 'e2ee-qwen3-6-35b-a3b',
        signingKey: kp.publicKeyHex,
        signingAddress: '0x$addr',
        intelQuote: base64.encode(cleanQuote.quoteBytes),
        fetchedAt: testNow,
      );
      final cleanEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        cleanAtt,
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{cleanQuote.rootFingerprint},
        verificationTime: testNow,
      );
      expect(cleanEval.passed, isTrue);
      expect(cleanEval.keyBoundLocally, isTrue);

      // Non-zero byte in REPORTDATA[20..32] -> FAIL CLOSED
      final dirtyQuote = _buildTdxQuote(
        signingAddressHex: addr,
        clientNonceHex: nonce,
        reportDataPaddingByte: 0x01,
      );
      final dirtyAtt = VeniceAttestationResult(
        serverVerified: true,
        nonce: nonce,
        clientNonce: nonce,
        attestedModel: 'e2ee-qwen3-6-35b-a3b',
        signingKey: kp.publicKeyHex,
        signingAddress: '0x$addr',
        intelQuote: base64.encode(dirtyQuote.quoteBytes),
        fetchedAt: testNow,
      );
      final dirtyEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        dirtyAtt,
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{dirtyQuote.rootFingerprint},
        verificationTime: testNow,
      );
      expect(dirtyEval.passed, isFalse);
      expect(dirtyEval.keyBoundLocally, isFalse);
      expect(dirtyEval.failures.join(' '), contains('REPORTDATA[20..32]'));
    });
  });

  group('S6 Part 2 — TOFU measurement pin store (Memory & SQLCipher DB)', () {
    final m1 = VeniceEnclaveMeasurements(
      mrtd: '44' * 48,
      rtmr0: '55' * 48,
      rtmr1: '66' * 48,
      rtmr2: '77' * 48,
      rtmr3: '88' * 48,
    );
    final m1UpperPrefixed = VeniceEnclaveMeasurements(
      mrtd: '0x${'44' * 48}'.toUpperCase(),
      rtmr0: '55' * 48,
      rtmr1: '66' * 48,
      rtmr2: '77' * 48,
      rtmr3: '88' * 48,
    );
    final m2 = VeniceEnclaveMeasurements(
      mrtd: '99' * 48,
      rtmr0: '55' * 48,
      rtmr1: 'aa' * 48,
      rtmr2: '77' * 48,
      rtmr3: '88' * 48,
    );

    test('VeniceEnclaveMeasurements normalizes hex, computes canonical SHA-256 fingerprint, and diffs registers',
        () {
      expect(m1, equals(m1UpperPrefixed));
      expect(m1.fingerprint, equals(m1UpperPrefixed.fingerprint));
      expect(m1.fingerprint.length, 64);
      expect(m1.fingerprint, isNot(equals(m2.fingerprint)));
      expect(m1.diffFields(m2), equals(<String>['MRTD', 'RTMR1']));
      expect(VeniceEnclaveMeasurements.fromJson(m1.toJson()), equals(m1));
    });

    Future<void> runStoreContractTests(VeniceTofuPinStore store) async {
      final t1 = DateTime.utc(2026, 6, 1, 10, 0);
      final t2 = DateTime.utc(2026, 6, 1, 11, 0);
      final t3 = DateTime.utc(2026, 6, 1, 12, 0);
      final t4 = DateTime.utc(2026, 6, 1, 13, 0);

      // 1. First use pins measurements (normalizing URL case/slashes and model whitespace).
      final first = await store.verifyOrPin(
        apiUrl: '  HTTPS://API.VENICE.AI/api/v1/// ',
        modelId: ' e2ee-qwen3-6-35b-a3b ',
        observed: m1,
        now: t1,
      );
      expect(first.status, VeniceTofuPinStatus.firstUsePinned);
      expect(first.pinned?.measurements, m1);
      expect(first.pinned?.apiUrl, 'https://api.venice.ai/api/v1');
      expect(first.pinned?.modelId, 'e2ee-qwen3-6-35b-a3b');
      expect(first.pinned?.firstSeenAt, t1);

      // 2. Second use with same measurements (different URL casing) -> matched & updates lastVerifiedAt.
      final second = await store.verifyOrPin(
        apiUrl: 'https://api.venice.ai/api/v1',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        observed: m1UpperPrefixed,
        now: t2,
      );
      expect(second.status, VeniceTofuPinStatus.matched);
      expect(second.pinned?.firstSeenAt, t1);
      expect(second.pinned?.lastVerifiedAt, t2);

      // 3. Different measurements -> changed, does NOT overwrite stored pin!
      final changed = await store.verifyOrPin(
        apiUrl: 'https://api.venice.ai/api/v1/',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        observed: m2,
        now: t3,
      );
      expect(changed.status, VeniceTofuPinStatus.changed);
      expect(changed.pinned?.measurements, m1);
      expect(changed.observed, m2);
      expect(changed.message, contains('MRTD'));

      final stillOld = await store.getPin(
        apiUrl: 'https://api.venice.ai/api/v1',
        modelId: 'e2ee-qwen3-6-35b-a3b',
      );
      expect(stillOld?.measurements, m1);

      // 4. Explicit user acceptance replaces stored pin -> next check matches.
      final accepted = await store.acceptNewMeasurements(
        apiUrl: 'https://api.venice.ai/api/v1',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        observed: m2,
        now: t4,
      );
      expect(accepted.measurements, m2);
      final afterAccept = await store.verifyOrPin(
        apiUrl: 'https://api.venice.ai/api/v1',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        observed: m2,
        now: t4,
      );
      expect(afterAccept.status, VeniceTofuPinStatus.matched);

      // 5. clearPin removes stored pin -> next check is firstUsePinned again.
      await store.clearPin(
        apiUrl: 'https://api.venice.ai/api/v1',
        modelId: 'e2ee-qwen3-6-35b-a3b',
      );
      expect(
        await store.getPin(
          apiUrl: 'https://api.venice.ai/api/v1',
          modelId: 'e2ee-qwen3-6-35b-a3b',
        ),
        isNull,
      );
    }

    test('MemoryVeniceTofuPinStore enforces TOFU lifecycle', () async {
      await runStoreContractTests(MemoryVeniceTofuPinStore());
    });

    test('DatabaseVeniceTofuPinStore persists pins in global_states across instances',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);

      final storeA = DatabaseVeniceTofuPinStore(db);
      await runStoreContractTests(storeA);

      // Verify persistence across separate store instances sharing the DB.
      await storeA.verifyOrPin(
        apiUrl: 'https://api.venice.ai/api/v1',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        observed: m1,
        now: testNow,
      );
      final storeB = DatabaseVeniceTofuPinStore(db);
      final reloaded = await storeB.getPin(
        apiUrl: 'https://api.venice.ai/api/v1',
        modelId: 'e2ee-qwen3-6-35b-a3b',
      );
      expect(reloaded?.measurements, m1);

      final row = await (db.select(db.globalStates)
            ..where((t) => t.key.equals(VeniceTofuPinStore.globalStateKey)))
          .getSingleOrNull();
      expect(row, isNotNull);
      expect(row!.key, 'venice_tofu_measurement_pins');
    });
  });

  group('S6 Part 2 — LLMService TOFU send blocking & explicit acceptance', () {
    late _ConfigurableVeniceAdapter adapter;
    late MemoryVeniceTofuPinStore pinStore;
    late LLMService service;

    setUp(() {
      adapter = _ConfigurableVeniceAdapter();
      pinStore = MemoryVeniceTofuPinStore();
      service = LLMService(
        dio: Dio()..httpClientAdapter = adapter,
        veniceTrustedRootFingerprints: <String>{adapter.rootFingerprint},
        veniceVerificationClock: () => testNow,
        veniceTofuPinStore: pinStore,
      );
    });

    tearDown(() => adapter.dispose());

    test('pins on first use, matches on repeat, BLOCKS send on code change, and recovers after accept',
        () async {
      // 1. First send -> firstUsePinned
      final firstReply = await service.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Turn 1'},
        ],
        _veniceConfig,
      );
      expect(firstReply.content, 'Hello from Venice enclave!');
      expect(
        service.veniceSecurityState.value.tofuStatus,
        VeniceTofuPinStatus.firstUsePinned,
      );
      final initialPinned =
          service.veniceSecurityState.value.tofuPinnedMeasurements;
      expect(initialPinned, isNotNull);

      // 2. Second send -> matched
      await service.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Turn 2'},
        ],
        _veniceConfig,
      );
      expect(
        service.veniceSecurityState.value.tofuStatus,
        VeniceTofuPinStatus.matched,
      );
      expect(adapter.chatCompletionRequests, 2);

      // 3. Enclave code changes (MRTD changes) -> fail closed, ZERO completion sent!
      adapter.mrtdByte = 0xee;
      service.clearVeniceAttestationCache();
      await expectLater(
        service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Must be blocked'},
              ],
              _veniceConfig,
            )
            .toList(),
        throwsA(
          isA<VeniceE2eeSecurityException>().having(
            (e) => e.code,
            'code',
            'tofu_measurement_changed',
          ),
        ),
      );
      expect(adapter.chatCompletionRequests, 2);

      final failedState = service.veniceSecurityState.value;
      expect(failedState.status, VeniceSecurityStatus.failed);
      expect(failedState.tofuStatus, VeniceTofuPinStatus.changed);
      expect(failedState.tofuPinnedMeasurements, initialPinned);
      expect(
        failedState.tofuObservedMeasurements?.mrtd,
        'ee' * 48,
      );

      // 4. Manual verifyVeniceEnclave also fails closed while unaccepted.
      final recheck = await service.verifyVeniceEnclave(_veniceConfig);
      expect(recheck.policyPassed, isFalse);
      expect(recheck.tofuStatus, VeniceTofuPinStatus.changed);

      // 5. Explicit user acceptance updates pin, re-verifies, and allows sends again.
      await service.acceptChangedVeniceEnclaveFingerprint(_veniceConfig);
      expect(
        service.veniceSecurityState.value.status,
        VeniceSecurityStatus.e2eeVerified,
      );
      expect(
        service.veniceSecurityState.value.tofuStatus,
        VeniceTofuPinStatus.matched,
      );

      final afterAcceptReply = await service.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Turn 3'},
        ],
        _veniceConfig,
      );
      expect(afterAcceptReply.content, 'Hello from Venice enclave!');
      expect(adapter.chatCompletionRequests, 3);
    });
  });

  group('S6 — TOFU pins persist across LLMService instances (vault DB)', () {
    test('a pin stored by one LLMService blocks a changed enclave in a fresh one',
        () async {
      final db = AppDatabase.forTesting(NativeDatabase.memory());
      addTearDown(db.close);
      final adapter = _ConfigurableVeniceAdapter();
      addTearDown(adapter.dispose);

      LLMService buildService() => LLMService(
            dio: Dio()..httpClientAdapter = adapter,
            veniceTrustedRootFingerprints: <String>{adapter.rootFingerprint},
            veniceVerificationClock: () => testNow,
            veniceTofuPinStore: DatabaseVeniceTofuPinStore(db),
          );

      // First session (before "restart"): pins on first use.
      final first = buildService();
      await first.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Turn 1'},
        ],
        _veniceConfig,
      );
      expect(
        first.veniceSecurityState.value.tofuStatus,
        VeniceTofuPinStatus.firstUsePinned,
      );

      // Second session with unchanged enclave: the stored pin matches.
      final second = buildService();
      await second.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Turn 2'},
        ],
        _veniceConfig,
      );
      expect(
        second.veniceSecurityState.value.tofuStatus,
        VeniceTofuPinStatus.matched,
      );
      expect(adapter.chatCompletionRequests, 2);

      // Third session after an enclave code change: fails closed, nothing sent.
      adapter.mrtdByte = 0xee;
      final third = buildService();
      await expectLater(
        third
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Must be blocked'},
              ],
              _veniceConfig,
            )
            .toList(),
        throwsA(
          isA<VeniceE2eeSecurityException>().having(
            (e) => e.code,
            'code',
            'tofu_measurement_changed',
          ),
        ),
      );
      expect(adapter.chatCompletionRequests, 2);
    });
  });

  group('S15 — Mode-aware attestation cache & keyBoundLocally re-check', () {
    test('TEE-only cached attestation (e2ee=false, keyBoundLocally=false) is NEVER reused for E2EE sends',
        () async {
      final adapter = _ConfigurableVeniceAdapter()
        ..bindWrongKeyAddressInQuote = true;
      addTearDown(adapter.dispose);

      final service = LLMService(
        dio: Dio()..httpClientAdapter = adapter,
        veniceTrustedRootFingerprints: <String>{adapter.rootFingerprint},
        veniceVerificationClock: () => testNow,
      );

      // 1. Verify via non-Venice provider (TEE-only evaluation -> e2ee=false).
      //    Because TEE-only does not check REPORTDATA[0..20] key binding, this
      //    passes and caches under `e2ee=false` with `keyBoundLocally == false`.
      final nonVeniceConfig = _veniceConfig.copyWith(
        provider: LLMProvider.openAICompatible,
      );
      final teeAtt = await service.verifyVeniceEnclave(nonVeniceConfig);
      expect(teeAtt.policyPassed, isTrue);
      expect(teeAtt.keyBoundLocally, isFalse);
      expect(adapter.attestationRequests, 1);

      // 2. Sending an E2EE request for the SAME (apiUrl, model) MUST NOT reuse
      //    the `e2ee=false` cache entry, MUST re-attest under E2EE policy, and
      //    MUST fail closed because `keyBoundLocally` is false!
      await expectLater(
        service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Secret E2EE'},
              ],
              _veniceConfig,
            )
            .toList(),
        throwsA(
          isA<VeniceE2eeSecurityException>().having(
            (e) => e.code,
            'code',
            'attestation_failed',
          ),
        ),
      );
      expect(adapter.attestationRequests, 2);
      expect(adapter.chatCompletionRequests, 0);
    });
  });

  group('S16 — Reasoning tokens vs /tee/signature coverage', () {
    late _ConfigurableVeniceAdapter adapter;
    late LLMService service;

    setUp(() {
      adapter = _ConfigurableVeniceAdapter();
      service = LLMService(
        dio: Dio()..httpClientAdapter = adapter,
        veniceTrustedRootFingerprints: <String>{adapter.rootFingerprint},
        veniceVerificationClock: () => testNow,
      );
    });

    tearDown(() => adapter.dispose());

    test('sets hasUnverifiedReasoning=true when reasoning was decrypted but signature covers content only',
        () async {
      adapter.reasoningChunks = <String>['Step 1: analyze quietly.'];
      adapter.contentChunks = <String>['Final answer.'];
      adapter.sigCoverageMode = _SigCoverageMode.contentOnly;

      final resp = await service.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Think first'},
        ],
        _veniceConfig,
      );
      expect(resp.reasoning, 'Step 1: analyze quietly.');
      expect(resp.content, 'Final answer.');

      final state = service.veniceSecurityState.value;
      expect(state.signatureStatus, VeniceSignatureStatus.verified);
      expect(state.lastSignatureVerification?.reasoningCoveredBySignature, isFalse);
      expect(state.hasUnverifiedReasoning, isTrue);
    });

    test('sets hasUnverifiedReasoning=false when signature covers raw SSE or reasoning+content',
        () async {
      adapter.reasoningChunks = <String>['Internal thought.'];
      adapter.contentChunks = <String>['Verified answer.'];

      // Case A: signature covers raw SSE body (contains encrypted reasoning + content)
      adapter.sigCoverageMode = _SigCoverageMode.rawSseResponse;
      await service.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Raw SSE signed'},
        ],
        _veniceConfig,
      );
      expect(
        service.veniceSecurityState.value.lastSignatureVerification
            ?.reasoningCoveredBySignature,
        isTrue,
      );
      expect(service.veniceSecurityState.value.hasUnverifiedReasoning, isFalse);

      // Case B: signature covers concatenated reasoning + content
      adapter.sigCoverageMode = _SigCoverageMode.combinedReasoningAndContent;
      await service.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Combined signed'},
        ],
        _veniceConfig,
      );
      expect(
        service.veniceSecurityState.value.lastSignatureVerification
            ?.reasoningCoveredBySignature,
        isTrue,
      );
      expect(service.veniceSecurityState.value.hasUnverifiedReasoning, isFalse);
    });

    test('sets hasUnverifiedReasoning=false and reasoningCoveredBySignature=null when no reasoning tokens exist',
        () async {
      adapter.reasoningChunks = <String>[];
      adapter.contentChunks = <String>['Plain content reply.'];
      adapter.sigCoverageMode = _SigCoverageMode.contentOnly;

      await service.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'No reasoning'},
        ],
        _veniceConfig,
      );
      expect(
        service.veniceSecurityState.value.lastSignatureVerification
            ?.reasoningCoveredBySignature,
        isNull,
      );
      expect(service.veniceSecurityState.value.hasUnverifiedReasoning, isFalse);
    });
  });

  group('S27 — LLMConfig.fromJson provider-aware apiUrl defaults', () {
    test('defaults stripped/missing/blank apiUrl to each provider canonical URL (never OpenAI for Venice)',
        () {
      for (final provider in LLMProvider.values) {
        final expectedUrl = LLMConfig.defaultApiUrlForProvider(provider);

        final missingUrl = LLMConfig.fromJson(<String, dynamic>{
          'provider': provider.name,
        });
        expect(missingUrl.apiUrl, expectedUrl, reason: 'missing ${provider.name}');

        final nullUrl = LLMConfig.fromJson(<String, dynamic>{
          'provider': provider.name,
          'apiUrl': null,
        });
        expect(nullUrl.apiUrl, expectedUrl, reason: 'null ${provider.name}');

        final blankUrl = LLMConfig.fromJson(<String, dynamic>{
          'provider': provider.name,
          'apiUrl': '   ',
        });
        expect(blankUrl.apiUrl, expectedUrl, reason: 'blank ${provider.name}');
      }

      final veniceStripped = LLMConfig.fromJson(<String, dynamic>{
        'provider': 'venice',
        'model': 'e2ee-qwen3-6-35b-a3b',
      });
      expect(veniceStripped.provider, LLMProvider.venice);
      expect(veniceStripped.apiUrl, 'https://api.venice.ai/api/v1');

      final veniceCustom = LLMConfig.fromJson(<String, dynamic>{
        'provider': 'venice',
        'apiUrl': 'https://custom.venice.example/api/v1',
      });
      expect(veniceCustom.apiUrl, 'https://custom.venice.example/api/v1');
    });
  });

  group('UI — TOFU badges, change-alert confirmation dialog, and S16 warning banner',
      () {
    testWidgets('VeniceSecurityBadge shows TDX Attested (TOFU), green E2EE Verified only when pinned, and RED Code Changed',
        (tester) async {
      final service = LLMService();
      final m1 = VeniceEnclaveMeasurements(
        mrtd: '44' * 48,
        rtmr0: '55' * 48,
        rtmr1: '66' * 48,
        rtmr2: '77' * 48,
        rtmr3: '88' * 48,
      );
      final m2 = VeniceEnclaveMeasurements(
        mrtd: '99' * 48,
        rtmr0: '55' * 48,
        rtmr1: '66' * 48,
        rtmr2: '77' * 48,
        rtmr3: '88' * 48,
      );

      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.e2eeVerified,
        modelId: 'e2ee-qwen3-6-35b-a3b',
        signatureStatus: VeniceSignatureStatus.verified,
        tofuStatus: VeniceTofuPinStatus.matched,
        tofuPinnedMeasurements: m1,
        tofuObservedMeasurements: m1,
        attestation: VeniceAttestationResult(
          serverVerified: true,
          nonce: 'a' * 64,
          clientNonce: 'a' * 64,
          attestedModel: 'e2ee-qwen3-6-35b-a3b',
          keyBoundLocally: true,
          nonceBoundLocally: true,
          nonceBindingMethod: 'raw',
          tdxQuoteSignatureVerified: true,
          qeReportBindingVerified: true,
          pckCertChainVerified: true,
          measurementsPinnedAndVerified: false,
          trustLevel: VeniceAttestationTrustLevel.locallyVerifiedChain,
          tofuStatus: VeniceTofuPinStatus.matched,
          policyPassed: true,
          fetchedAt: testNow,
        ),
        updatedAt: testNow,
      );

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            llmServiceProvider.overrideWithValue(service),
          ],
          child: MaterialApp(
            theme: AppTheme.darkTheme,
            home: const Scaffold(body: Center(child: VeniceSecurityBadge())),
          ),
        ),
      );

      // TOFU matched without vendor allowlist -> cyan "TDX Attested (TOFU)", NEVER green "E2EE Verified"
      expect(find.text('TDX Attested (TOFU)'), findsOneWidget);
      expect(find.text('E2EE Verified'), findsNothing);

      // TOFU changed -> RED "Code Changed" with Icons.gpp_bad
      service.veniceSecurityState.value = service.veniceSecurityState.value
          .copyWith(
        status: VeniceSecurityStatus.failed,
        tofuStatus: VeniceTofuPinStatus.changed,
        tofuPinnedMeasurements: m1,
        tofuObservedMeasurements: m2,
      );
      await tester.pump();
      expect(find.text('Code Changed'), findsOneWidget);
      final icon = tester.widget<Icon>(find.byIcon(Icons.gpp_bad));
      expect(icon.color, const Color(0xFFEF4444));
    });

    testWidgets('Inspector sheet renders TOFU changed alert + confirmation dialog and S16 unverified reasoning banner',
        (tester) async {
      final adapter = _ConfigurableVeniceAdapter();
      addTearDown(adapter.dispose);
      final service = LLMService(
        dio: Dio()..httpClientAdapter = adapter,
        veniceTrustedRootFingerprints: <String>{adapter.rootFingerprint},
        veniceVerificationClock: () => testNow,
      );

      // Pin initial fingerprint then change MRTD to trigger TOFU change alert.
      await tester.runAsync(() async {
        await service.verifyVeniceEnclave(_veniceConfig);
        adapter.mrtdByte = 0xcc;
        service.clearVeniceAttestationCache();
        await service.verifyVeniceEnclave(_veniceConfig);
      });
      expect(
        service.veniceSecurityState.value.tofuStatus,
        VeniceTofuPinStatus.changed,
      );

      await tester.binding.setSurfaceSize(const Size(800, 1000));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            llmServiceProvider.overrideWithValue(service),
            veniceActiveLlmConfigProvider.overrideWithValue(_veniceConfig),
          ],
          child: MaterialApp(
            theme: AppTheme.darkTheme,
            home: Scaffold(
              body: Builder(
                builder: (context) => Center(
                  child: ElevatedButton(
                    key: const Key('open-sheet'),
                    onPressed: () => VeniceSecurityInspectorSheet.show(context),
                    child: const Text('Open'),
                  ),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.byKey(const Key('open-sheet')));
      await tester.pumpAndSettle();

      // Alert card & Accept New Fingerprint button visible.
      expect(find.text('Enclave Code Changed'), findsOneWidget);
      expect(
        find.byKey(const Key('venice-tofu-changed-alert-card')),
        findsOneWidget,
      );
      expect(find.textContaining('MRTD:'), findsOneWidget);

      // Tap Accept New Fingerprint -> opens confirmation dialog.
      await tester.tap(
        find.byKey(const Key('venice-accept-tofu-fingerprint-button')),
      );
      await tester.pumpAndSettle();
      expect(find.text('Accept New Enclave Fingerprint?'), findsOneWidget);

      // Confirm acceptance -> updates pin, re-verifies, clears red alert!
      await tester.tap(
        find.byKey(const Key('venice-confirm-accept-tofu-button')),
      );
      await tester.pumpAndSettle();

      expect(
        find.byKey(const Key('venice-tofu-changed-alert-card')),
        findsNothing,
      );
      expect(
        service.veniceSecurityState.value.tofuStatus,
        VeniceTofuPinStatus.matched,
      );

      // Also verify S16 unverified reasoning warning banner displays when active.
      service.veniceSecurityState.value = service.veniceSecurityState.value
          .copyWith(hasUnverifiedReasoning: true);
      await tester.pumpAndSettle();
      expect(
        find.byKey(const Key('venice-unverified-reasoning-warning')),
        findsOneWidget,
      );
      expect(
        find.text('Reasoning Tokens Not Covered by Signature'),
        findsOneWidget,
      );
    });

    test('F-1 / F-4: rejects duplicate SSE completion ID replay and isolates endpoints on switch',
        () async {
      final adapter = _ConfigurableVeniceAdapter()
        ..fixedCompletionId = 'chatcmpl-reused-1';
      addTearDown(adapter.dispose);
      final service = LLMService(
        dio: Dio()..httpClientAdapter = adapter,
        veniceTrustedRootFingerprints: <String>{adapter.rootFingerprint},
        veniceVerificationClock: () => testNow,
      );

      // 1. First completion with id 'chatcmpl-reused-1' succeeds.
      final first = await service.generateWithReasoning(
        const <Map<String, dynamic>>[
          <String, dynamic>{'role': 'user', 'content': 'Turn 1'},
        ],
        _veniceConfig,
      );
      expect(first.content, 'Hello from Venice enclave!');

      // 2. Second completion reusing the same SSE id fails closed.
      await expectLater(
        service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Turn 2'},
              ],
              _veniceConfig,
            )
            .toList(),
        throwsA(
          isA<VeniceE2eeSecurityException>().having(
            (e) => e.code,
            'code',
            'duplicate_completion_id',
          ),
        ),
      );
      expect(service.veniceSecurityState.value.status, VeniceSecurityStatus.failed);

      // 3. F-4: Switching to a different endpoint with the same model clears
      //    previous failure & records so verifyVeniceEnclave succeeds and
      //    verifyLastVeniceSignature refuses to call the old endpoint.
      final altConfig = _veniceConfig.copyWith(
        apiUrl: 'https://alt.venice.example/api/v1',
        apiKey: 'alt-endpoint-key',
      );
      final altAtt = await service.verifyVeniceEnclave(altConfig);
      expect(altAtt.policyPassed, isTrue);
      expect(
        service.veniceSecurityState.value.status,
        VeniceSecurityStatus.e2eeVerified,
      );
      expect(
        service.veniceSecurityState.value.signatureStatus,
        VeniceSignatureStatus.none,
      );

      final sigCheck = await service.verifyLastVeniceSignature(altConfig);
      expect(sigCheck.verified, isFalse);
      expect(sigCheck.status, VeniceSignatureStatus.error);
    });

    testWidgets(
      'F-1 UI regression: VeniceSecurityStatus.failed is never masked by unbound-signature amber badge',
      (tester) async {
        final service = LLMService();
        service.veniceSecurityState.value = VeniceConnectionSecurityState(
          status: VeniceSecurityStatus.failed,
          modelId: 'e2ee-qwen3-6-35b-a3b',
          signatureStatus: VeniceSignatureStatus.verified,
          lastSignatureVerification: VeniceSignatureVerificationResult(
            requestId: 'chatcmpl-proxy-1',
            verified: true,
            status: VeniceSignatureStatus.verified,
            hashesVerifiedLocally: false,
            verifiedAt: testNow,
          ),
          errorMessage: 'Attestation quote rejected',
          updatedAt: testNow,
        );

        await tester.pumpWidget(
          ProviderScope(
            overrides: [
              llmServiceProvider.overrideWithValue(service),
              veniceActiveLlmConfigProvider.overrideWithValue(_veniceConfig),
            ],
            child: MaterialApp(
              theme: AppTheme.darkTheme,
              home: const Scaffold(body: Center(child: VeniceSecurityBadge())),
            ),
          ),
        );

        expect(find.text('E2EE Failed'), findsOneWidget);
        expect(find.text('Signed (Unbound)'), findsNothing);
      },
    );
  });
}
