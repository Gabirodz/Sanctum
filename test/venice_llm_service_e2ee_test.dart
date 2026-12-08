import 'dart:async';
import 'dart:convert';

import 'package:crypto/crypto.dart' as dart_crypto;
import 'package:dio/dio.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/domain/models/tool_calling.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/tool_calling/openai_tool_calling_adapter.dart';
import 'package:native_tavern/domain/services/tool_calling/tool_generation_loop.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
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
        rawXY = Uint8List.fromList((domain.G * d)!.getEncoded(false).sublist(1));
}

_TestEcKey _p256Key(int seed) => _TestEcKey(
      ECCurve_secp256r1(),
      BigInt.parse(
        '300000000000000000000000000000000000000000000000000000000000000$seed',
        radix: 16,
      ),
    );

_TestEcKey _p384Key(int seed) => _TestEcKey(
      ECCurve_secp384r1(),
      BigInt.parse(
        '400000000000000000000000000000000000000000000000'
        '00000000000000000000000000000000000000000000000$seed',
        radix: 16,
      ),
    );

Uint8List _signEcdsaRaw(
  Uint8List message,
  _TestEcKey key, {
  required Digest digest,
  required int blockLength,
  required int coordBytes,
}) {
  final signer = ECDSASigner(digest, HMac(digest, blockLength))
    ..init(true, PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(key.d, key.domain)));
  final sig = signer.generateSignature(message) as ECSignature;
  return Uint8List(coordBytes * 2)
    ..setRange(0, coordBytes, _bigIntToFixedBytes(sig.r, coordBytes))
    ..setRange(coordBytes, coordBytes * 2, _bigIntToFixedBytes(sig.s, coordBytes));
}

Uint8List _signEcdsaP256Der(Uint8List message, _TestEcKey key) {
  final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
    ..init(true, PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(key.d, key.domain)));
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

ASN1Object _asn1Explicit(int tag, ASN1Object inner) {
  return ASN1Object(tag: tag)..valueBytes = inner.encode();
}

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

String _b64UrlNoPad(Uint8List bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// Builds a TDX v4 quote with real P-256 signature, local `REPORTDATA[0..20]`
/// signing address, local `REPORTDATA[32..64]` nonce binding, and optional
/// full `certDataType == 6` QE Report + PEM PCK cert chain.
({Uint8List quoteBytes, String? rootFingerprint}) _buildTdxQuote({
  required String signingAddressHex,
  required String clientNonceHex,
  int tdAttributesFirstByte = 0x00,
  bool includeFullPckChain = false,
}) {
  const headerSize = 48;
  const bodySize = 584;
  final attKey = _p256Key(7);

  int certDataType = 0;
  Uint8List certData = Uint8List(32);
  String? rootFingerprint;

  if (includeFullPckChain) {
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
    rootFingerprint =
        VeniceE2eeCrypto.bytesToHex(VeniceE2eeCrypto.sha256Bytes(rootDer));

    final qeAuthData = Uint8List.fromList(utf8.encode('qe-auth'));
    final qeReport = Uint8List(384);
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
    final pemBytes =
        Uint8List.fromList(utf8.encode('${_derToPem(leafDer)}${_derToPem(rootDer)}'));

    certDataType = 6;
    certData = Uint8List(384 + 64 + 2 + qeAuthData.length + 2 + 4 + pemBytes.length);
    final cv = ByteData.sublistView(certData);
    certData.setRange(0, 384, qeReport);
    certData.setRange(384, 448, qeSig);
    cv.setUint16(448, qeAuthData.length, Endian.little);
    certData.setRange(450, 450 + qeAuthData.length, qeAuthData);
    final off = 450 + qeAuthData.length;
    cv.setUint16(off, 5, Endian.little);
    cv.setUint32(off + 2, pemBytes.length, Endian.little);
    certData.setRange(off + 6, off + 6 + pemBytes.length, pemBytes);
  }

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
  bytes[headerSize + 120] = tdAttributesFirstByte;
  bytes.fillRange(headerSize + 136, headerSize + 184, 0x44); // mrtd
  bytes.fillRange(headerSize + 328, headerSize + 376, 0x55); // rtmr0
  bytes.fillRange(headerSize + 376, headerSize + 424, 0x66); // rtmr1
  bytes.fillRange(headerSize + 424, headerSize + 472, 0x77); // rtmr2
  bytes.fillRange(headerSize + 472, headerSize + 520, 0x88); // rtmr3

  final addrBytes = VeniceE2eeCrypto.parseHex(signingAddressHex)!;
  bytes.setRange(headerSize + 520, headerSize + 520 + addrBytes.length, addrBytes);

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
  view.setUint16(sigOffset + 128, certDataType, Endian.little);
  view.setUint32(sigOffset + 130, certData.length, Endian.little);
  bytes.setRange(sigOffset + 134, sigOffset + 134 + certData.length, certData);

  return (quoteBytes: bytes, rootFingerprint: rootFingerprint);
}

/// Real EIP-191 ECDSA signer using a secp256k1 private key.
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
    '2234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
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

enum _ChunkCorruptionMode { none, unencryptedPlaintext, tamperedAuthTag }

enum _SignatureBehavior { valid, rogueSigner, http404, timeout, replayWrongRequest }

/// Realistic mock Venice enclave HTTP adapter with real secp256k1 encryption,
/// P-256 signed Intel TDX v4 attestation, full X.509 v3 PCK chain, request-bound
/// EIP-191 response signing (`sha256(req):sha256(resp)`), and ES384 JWKS-signed
/// NRAS v3 responses.
class _MockVeniceEnclaveAdapter implements HttpClientAdapter {
  final VeniceEphemeralKeyPair enclaveKeyPair;
  final VeniceEphemeralKeyPair rogueKeyPair;
  final _TestEcKey nrasKey = _p384Key(8);
  late final String enclaveAddress;
  late final String rogueAddress;
  late final String testRootFingerprint;

  bool debugModeAttestation = false;
  bool badNonceAttestation = false;
  bool includeFullPckChain = true;
  bool modelsEndpointFails = false;
  bool dropSupportsE2ee = false;
  bool omitCompletionId = false;
  _ChunkCorruptionMode corruptionMode = _ChunkCorruptionMode.none;
  _SignatureBehavior signatureBehavior = _SignatureBehavior.valid;
  List<String> reasoningChunks = <String>['Thinking about secret.'];
  List<String> contentChunks = <String>['Hello ', 'from ', 'TDX enclave!'];
  String completionId = 'chatcmpl-venice-e2ee-42';
  int _completionCounter = 0;
  bool autoIncrementCompletionId = false;

  /// Optional per-requestId overrides for concurrent request tests.
  final Map<String, _SignatureBehavior> signatureBehaviorByRequestId =
      <String, _SignatureBehavior>{};
  final Map<String, String> _wireBodyByRequestId = <String, String>{};
  final Map<String, String> _contentByRequestId = <String, String>{};
  Future<void> Function(String requestId)? onBeforeSignatureResponse;

  final List<RequestOptions> requests = <RequestOptions>[];
  String? lastCompletionWireBody;
  Map<String, dynamic>? lastCompletionJson;
  Map<String, dynamic>? lastCompletionHeaders;
  final List<Map<String, String>> enclaveDecryptedMessages =
      <Map<String, String>>[];
  int attestationRequestsCount = 0;
  int chatCompletionsCount = 0;
  int signatureRequestsCount = 0;
  int nrasRequestsCount = 0;
  String? _lastAttestationNonce;
  String? lastRootFingerprint;

  _MockVeniceEnclaveAdapter()
      : enclaveKeyPair = VeniceE2eeCrypto.generateEphemeralKeyPair(),
        rogueKeyPair = VeniceE2eeCrypto.generateEphemeralKeyPair() {
    enclaveAddress = VeniceE2eeCrypto.deriveSigningAddressFromKey(
      enclaveKeyPair.publicKeyHex,
    )!;
    rogueAddress = VeniceE2eeCrypto.deriveSigningAddressFromKey(
      rogueKeyPair.publicKeyHex,
    )!;
    testRootFingerprint = _buildTdxQuote(
      signingAddressHex: enclaveAddress,
      clientNonceHex: 'aa' * 32,
      includeFullPckChain: true,
    ).rootFingerprint!;
  }

  void dispose() {
    enclaveKeyPair.dispose();
    rogueKeyPair.dispose();
  }

  ResponseBody _jsonResponse(Object payload, {int statusCode = 200}) {
    return ResponseBody.fromString(
      jsonEncode(payload),
      statusCode,
      headers: <String, List<String>>{
        Headers.contentTypeHeader: <String>['application/json'],
      },
    );
  }

  String _signNrasJwt(Map<String, dynamic> claims) {
    final headerB64 = _b64UrlNoPad(
      Uint8List.fromList(
        utf8.encode(
          jsonEncode(<String, dynamic>{
            'alg': 'ES384',
            'typ': 'JWT',
            'kid': 'mock-nras-es384',
          }),
        ),
      ),
    );
    final payloadB64 = _b64UrlNoPad(
      Uint8List.fromList(utf8.encode(jsonEncode(claims))),
    );
    final sig = _signEcdsaRaw(
      Uint8List.fromList(ascii.encode('$headerB64.$payloadB64')),
      nrasKey,
      digest: SHA384Digest(),
      blockLength: 128,
      coordBytes: 48,
    );
    return '$headerB64.$payloadB64.${_b64UrlNoPad(sig)}';
  }

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    requests.add(options);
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
    final host = options.uri.host;

    // NVIDIA NRAS JWKS endpoint
    if (host == 'nras.attestation.nvidia.com' &&
        path == '/.well-known/jwks.json' &&
        options.method == 'GET') {
      return _jsonResponse(<String, dynamic>{
        'keys': <Map<String, dynamic>>[
          <String, dynamic>{
            'kty': 'EC',
            'crv': 'P-384',
            'kid': 'mock-nras-es384',
            'x': _b64UrlNoPad(Uint8List.fromList(nrasKey.rawXY.sublist(0, 48))),
            'y': _b64UrlNoPad(Uint8List.fromList(nrasKey.rawXY.sublist(48))),
          },
        ],
      });
    }

    // NVIDIA NRAS v3 GPU verification endpoint
    if (host == 'nras.attestation.nvidia.com' &&
        path == '/v3/attest/gpu' &&
        options.method == 'POST') {
      nrasRequestsCount++;
      final body = jsonDecode(rawBody ?? '{}') as Map<String, dynamic>;
      final jwt = _signNrasJwt(<String, dynamic>{
        'iss': 'https://nras.attestation.nvidia.com',
        'exp': DateTime.utc(2026, 6, 2).millisecondsSinceEpoch ~/ 1000,
        'x-nvidia-overall-att-result': true,
        'eat_nonce': body['nonce'] ?? _lastAttestationNonce ?? '',
        'hwmodel': 'HOPPER',
        'secboot': true,
        'dbgstat': 'disabled',
      });
      return _jsonResponse(<dynamic>[
        <dynamic>['JWT', jwt],
        <String, dynamic>{'GPU-0': jwt},
      ]);
    }

    // GET /models
    if (path.endsWith('/models') && options.method == 'GET') {
      if (modelsEndpointFails) {
        return _jsonResponse(<String, dynamic>{'error': 'server error'},
            statusCode: 500);
      }
      return _jsonResponse(<String, dynamic>{
        'object': 'list',
        'data': <Map<String, dynamic>>[
          <String, dynamic>{
            'id': 'e2ee-qwen3-6-35b-a3b',
            'model_spec': <String, dynamic>{
              'privacy': 'private',
              'availableContextTokens': 131072,
              'capabilities': <String, dynamic>{
                'supportsE2EE': !dropSupportsE2ee,
                'supportsTeeAttestation': true,
                'supportsReasoning': true,
                'supportsFunctionCalling': true,
                'supportsVision': false,
              },
            },
          },
          <String, dynamic>{
            'id': 'fake-e2ee-model',
            'model_spec': <String, dynamic>{
              'privacy': 'private',
              'capabilities': <String, dynamic>{
                'supportsE2EE': false,
                'supportsTeeAttestation': false,
              },
            },
          },
          <String, dynamic>{
            'id': 'tee-llama-3-3-70b',
            'model_spec': <String, dynamic>{
              'privacy': 'private',
              'capabilities': <String, dynamic>{
                'supportsE2EE': false,
                'supportsTeeAttestation': true,
              },
            },
          },
          <String, dynamic>{
            'id': 'llama-3.3-70b',
            'model_spec': <String, dynamic>{
              'privacy': 'anonymized',
              'capabilities': <String, dynamic>{
                'supportsE2EE': false,
                'supportsTeeAttestation': false,
              },
            },
          },
        ],
      });
    }

    // GET /tee/attestation
    if (path.endsWith('/tee/attestation') && options.method == 'GET') {
      attestationRequestsCount++;
      final model = options.queryParameters['model']?.toString() ?? '';
      final clientNonce = options.queryParameters['nonce']?.toString() ?? '';
      _lastAttestationNonce = clientNonce;
      final built = _buildTdxQuote(
        signingAddressHex: enclaveAddress,
        clientNonceHex: badNonceAttestation ? ('00' * 32) : clientNonce,
        tdAttributesFirstByte: debugModeAttestation ? 0x01 : 0x00,
        includeFullPckChain: includeFullPckChain,
      );
      lastRootFingerprint = built.rootFingerprint;

      return _jsonResponse(<String, dynamic>{
        'verified': true,
        'nonce': badNonceAttestation ? '00' * 32 : clientNonce,
        'model': model,
        'tee_provider': 'phala-tdx',
        'signing_key': enclaveKeyPair.publicKeyHex,
        'signing_address': '0x$enclaveAddress',
        'intel_quote': base64.encode(built.quoteBytes),
        'nvidia_payload': jsonEncode(<String, dynamic>{
          'nonce': clientNonce,
          'arch': 'HOPPER',
          'evidence_list': <Map<String, dynamic>>[
            <String, dynamic>{
              'certificate': 'mock-cert-pem',
              'evidence': 'mock-spdm-evidence',
              'arch': 'HOPPER',
            },
          ],
        }),
        'server_verification': <String, dynamic>{
          'tdx': <String, dynamic>{'valid': true},
          'nvidia': <String, dynamic>{'valid': true},
          'nonceBinding': <String, dynamic>{'bound': !badNonceAttestation},
          'signingAddressBinding': <String, dynamic>{'bound': true},
          'verifiedAt': '2026-12-04T08:40:00Z',
        },
      });
    }

    // GET /tee/signature
    if (path.endsWith('/tee/signature') && options.method == 'GET') {
      signatureRequestsCount++;
      final reqId = options.queryParameters['request_id']?.toString() ?? '';
      if (onBeforeSignatureResponse != null) {
        await onBeforeSignatureResponse!(reqId);
      }
      final behavior = signatureBehaviorByRequestId[reqId] ?? signatureBehavior;
      if (behavior == _SignatureBehavior.http404) {
        return _jsonResponse(<String, dynamic>{'error': 'not found'},
            statusCode: 404);
      }
      if (behavior == _SignatureBehavior.timeout) {
        throw DioException.receiveTimeout(
          timeout: const Duration(seconds: 10),
          requestOptions: options,
        );
      }
      final fullText = _contentByRequestId[reqId] ?? contentChunks.join();
      final reqWire = _wireBodyByRequestId[reqId] ?? lastCompletionWireBody ?? '';
      final signedHashPair = behavior == _SignatureBehavior.replayWrongRequest
          ? '${dart_crypto.sha256.convert(utf8.encode('{"different":"request"}'))}:'
              '${dart_crypto.sha256.convert(utf8.encode(fullText))}'
          : '${dart_crypto.sha256.convert(utf8.encode(reqWire))}:'
              '${dart_crypto.sha256.convert(utf8.encode(fullText))}';
      if (behavior == _SignatureBehavior.rogueSigner) {
        final sigHex = _signEip191(signedHashPair, rogueKeyPair.privateKey);
        return _jsonResponse(<String, dynamic>{
          'text': signedHashPair,
          'signature': sigHex,
          'signing_address': '0x$rogueAddress',
        });
      }
      final sigHex = _signEip191(signedHashPair, enclaveKeyPair.privateKey);
      return _jsonResponse(<String, dynamic>{
        'text': signedHashPair,
        'signature': sigHex,
        'signing_address': '0x$enclaveAddress',
      });
    }

    // POST /chat/completions
    if (path.endsWith('/chat/completions') && options.method == 'POST') {
      chatCompletionsCount++;
      lastCompletionWireBody = rawBody;
      lastCompletionHeaders = Map<String, dynamic>.from(options.headers);
      final json = jsonDecode(rawBody ?? '{}') as Map<String, dynamic>;
      lastCompletionJson = json;

      final veniceParams =
          json['venice_parameters'] as Map<String, dynamic>? ?? const {};
      final isE2ee = veniceParams['enable_e2ee'] == true;

      if (!isE2ee) {
        if (json['stream'] == true) {
          final sse = StringBuffer()
            ..writeln(
              'data: ${jsonEncode(<String, dynamic>{
                'id': 'chatcmpl-plain-1',
                'choices': <Map<String, dynamic>>[
                  <String, dynamic>{
                    'delta': <String, dynamic>{'content': 'Plaintext reply'},
                  },
                ],
              })}',
            )
            ..writeln('data: [DONE]');
          return ResponseBody.fromString(
            sse.toString(),
            200,
            headers: <String, List<String>>{
              Headers.contentTypeHeader: <String>['text/event-stream'],
            },
          );
        }
        return _jsonResponse(<String, dynamic>{
          'id': 'chatcmpl-plain-1',
          'choices': <Map<String, dynamic>>[
            <String, dynamic>{
              'message': <String, dynamic>{
                'role': 'assistant',
                'content': 'Plaintext reply',
              },
            },
          ],
        });
      }

      // E2EE request: decrypt incoming user/system messages with enclave key
      final clientPubKey =
          options.headers['X-Venice-TEE-Client-Pub-Key']?.toString() ?? '';
      enclaveDecryptedMessages.clear();
      final msgs = json['messages'] as List<dynamic>;
      for (final item in msgs) {
        final m = item as Map<String, dynamic>;
        final role = m['role'] as String;
        final content = m['content'] as String;
        if (role == 'user' || role == 'system') {
          final decrypted = VeniceE2eeCrypto.decryptChunk(
            content,
            enclaveKeyPair.privateKey,
          );
          enclaveDecryptedMessages.add(<String, String>{
            'role': role,
            'content': decrypted,
          });
        } else {
          enclaveDecryptedMessages.add(<String, String>{
            'role': role,
            'content': content,
          });
        }
      }

      final currentId = omitCompletionId
          ? null
          : (autoIncrementCompletionId
              ? 'chatcmpl-venice-e2ee-${++_completionCounter}'
              : completionId);
      final currentContentChunks = List<String>.from(contentChunks);
      if (currentId != null) {
        _wireBodyByRequestId[currentId] = rawBody ?? '';
        _contentByRequestId[currentId] = currentContentChunks.join();
      }

      final sse = StringBuffer();
      sse.writeln(
        'data: ${jsonEncode(<String, dynamic>{
          if (currentId != null) 'id': currentId,
          'choices': <Map<String, dynamic>>[
            <String, dynamic>{
              'delta': <String, dynamic>{'role': 'assistant', 'content': ''},
            },
          ],
        })}',
      );

      for (final rChunk in reasoningChunks) {
        final enc = VeniceE2eeCrypto.encryptMessage(rChunk, clientPubKey);
        sse.writeln(
          'data: ${jsonEncode(<String, dynamic>{
            if (currentId != null) 'id': currentId,
            'choices': <Map<String, dynamic>>[
              <String, dynamic>{
                'delta': <String, dynamic>{'reasoning_content': enc},
              },
            ],
          })}',
        );
      }

      for (var i = 0; i < currentContentChunks.length; i++) {
        final cChunk = currentContentChunks[i];
        String payload;
        if (corruptionMode == _ChunkCorruptionMode.unencryptedPlaintext &&
            i == 0) {
          payload = cChunk;
        } else {
          payload = VeniceE2eeCrypto.encryptMessage(cChunk, clientPubKey);
          if (corruptionMode == _ChunkCorruptionMode.tamperedAuthTag &&
              i == 0) {
            final lastChar = payload.substring(payload.length - 1);
            final flipped = lastChar == '0' ? '1' : '0';
            payload = '${payload.substring(0, payload.length - 1)}$flipped';
          }
        }
        sse.writeln(
          'data: ${jsonEncode(<String, dynamic>{
            if (currentId != null) 'id': currentId,
            'choices': <Map<String, dynamic>>[
              <String, dynamic>{
                'delta': <String, dynamic>{'content': payload},
              },
            ],
          })}',
        );
      }

      sse.writeln(
        'data: ${jsonEncode(<String, dynamic>{
          if (currentId != null) 'id': currentId,
          'choices': <Map<String, dynamic>>[
            <String, dynamic>{
              'delta': <String, dynamic>{},
              'finish_reason': 'stop',
            },
          ],
        })}',
      );
      sse.writeln('data: [DONE]');

      return ResponseBody.fromString(
        sse.toString(),
        200,
        headers: <String, List<String>>{
          Headers.contentTypeHeader: <String>['text/event-stream'],
        },
      );
    }

    return _jsonResponse(<String, dynamic>{'error': 'Not found: $path'},
        statusCode: 404);
  }

  @override
  void close({bool force = false}) {}
}

LLMConfig _veniceConfig({
  String model = 'e2ee-qwen3-6-35b-a3b',
  String apiUrl = 'https://api.venice.ai/api/v1',
  List<String> stopSequences = const <String>['USER:', 'STOP'],
  String reasoningEffort = ReasoningEffort.high,
}) {
  return LLMConfig(
    provider: LLMProvider.venice,
    model: model,
    apiKey: 'venice-secret-test-key-1234',
    apiUrl: apiUrl,
    stopSequences: stopSequences,
    reasoningEffort: reasoningEffort,
  );
}

void main() {
  group('LLMService Venice E2EE hardened integration', () {
    late _MockVeniceEnclaveAdapter adapter;
    late LLMService service;

    setUp(() {
      adapter = _MockVeniceEnclaveAdapter();
      final dio = Dio()..httpClientAdapter = adapter;
      service = LLMService(
        dio: dio,
        veniceTrustedRootFingerprints: <String>{adapter.testRootFingerprint},
        veniceVerificationClock: () => DateTime.utc(2026, 6, 1),
      );
    });

    tearDown(() {
      adapter.dispose();
    });

    test(
      'H2: zero-plaintext folding encrypts 100% of assistant history, allowlists role/content only, and suppresses plaintext logs',
      () async {
        const secretSystem = 'TOP_SECRET_SYSTEM_DIRECTIVE_9981';
        const secretAssistant = 'SECRET_CHARACTER_DIALOGUE_4421';
        const secretUser = 'CONFIDENTIAL_USER_PROMPT_7742';
        adapter.reasoningChunks = <String>['HIDDEN_CHAIN_OF_THOUGHT_5512'];
        adapter.contentChunks = <String>[
          'SECRET_REPLY_PART_A_',
          'SECRET_REPLY_PART_B_8831',
        ];

        final capturedLogs = <String>[];
        final originalDebugPrint = debugPrint;
        debugPrint = (String? message, {int? wrapWidth}) {
          if (message != null) capturedLogs.add(message);
        };

        try {
          final config = _veniceConfig();
          final chunks = await service
              .generateStreamWithReasoning(
                const <Map<String, dynamic>>[
                  <String, dynamic>{
                    'role': 'system',
                    'content': secretSystem,
                    'extra_metadata': 'MUST_BE_STRIPPED_1',
                  },
                  <String, dynamic>{
                    'role': 'assistant',
                    'content': secretAssistant,
                    'name': 'CharacterName_MUST_BE_STRIPPED',
                  },
                  <String, dynamic>{
                    'role': 'user',
                    'content': secretUser,
                    'custom_field': 'MUST_BE_STRIPPED_2',
                  },
                ],
                config,
              )
              .toList();

          expect(
            chunks.where((c) => c.reasoning != null).map((c) => c.reasoning!).join(),
            'HIDDEN_CHAIN_OF_THOUGHT_5512',
          );
          expect(
            chunks.where((c) => c.content != null).map((c) => c.content!).join(),
            'SECRET_REPLY_PART_A_SECRET_REPLY_PART_B_8831',
          );

          // ZERO plaintext system, assistant, user, or stripped field values on wire.
          final wire = adapter.lastCompletionWireBody!;
          expect(wire, isNot(contains(secretSystem)));
          expect(wire, isNot(contains(secretAssistant)));
          expect(wire, isNot(contains(secretUser)));
          expect(wire, isNot(contains('MUST_BE_STRIPPED')));

          // Every outgoing wire message has strictly {'role', 'content'} and role in {'system', 'user'}.
          final wireMsgs =
              (adapter.lastCompletionJson!['messages'] as List<dynamic>)
                  .cast<Map<String, dynamic>>();
          for (final m in wireMsgs) {
            expect(m.keys.toSet(), equals(<String>{'role', 'content'}));
            expect(m['role'], anyOf('system', 'user'));
            expect(VeniceE2eeCrypto.isValidEncryptedHex(m['content'] as String), isTrue);
          }

          // Enclave decrypted a single merged system prompt (containing both
          // system prompt and folded assistant history) plus the user turn so
          // Venice's proxy never concatenates separate system ciphertexts.
          expect(
            wireMsgs.where((m) => m['role'] == 'system').length,
            1,
          );
          expect(adapter.enclaveDecryptedMessages.length, 2);
          expect(
            adapter.enclaveDecryptedMessages[0]['content'],
            contains(secretSystem),
          );
          expect(
            adapter.enclaveDecryptedMessages[0]['content'],
            contains('Assistant: $secretAssistant'),
          );
          expect(adapter.enclaveDecryptedMessages[1]['content'], secretUser);

          // Full PCK chain verified + request-bound signature verified.
          final sec = service.veniceSecurityState.value;
          expect(sec.status, VeniceSecurityStatus.e2eeVerified);
          expect(
            sec.trustLevel,
            VeniceAttestationTrustLevel.locallyVerifiedChain,
          );
          expect(sec.hasPlaintextAssistantHistory, isFalse);
          expect(sec.signatureStatus, VeniceSignatureStatus.verified);
          expect(sec.lastSignatureVerification?.verified, isTrue);

          // Zero plaintext in debug logs (R8: aggregate metadata only).
          final allLogs = capturedLogs.join('\n');
          expect(allLogs, contains('[E2EE]'));
          expect(allLogs, contains('Messages: count=2'));
          expect(allLogs, isNot(contains(secretSystem)));
          expect(allLogs, isNot(contains(secretAssistant)));
          expect(allLogs, isNot(contains(secretUser)));
        } finally {
          debugPrint = originalDebugPrint;
        }
      },
    );

    test(
      'R29: a trailing assistant prefill or partial reply is kept and continued, not dropped',
      () async {
        const priorAssistant = 'EARLIER_ASSISTANT_TURN_1';
        const userTurn = 'USER_REQUEST_2';
        const partial = 'PARTIAL_REPLY_PREFIX_3';
        adapter.contentChunks = <String>['continuation'];

        await service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'system', 'content': 'sys'},
                <String, dynamic>{'role': 'assistant', 'content': priorAssistant},
                <String, dynamic>{'role': 'user', 'content': userTurn},
                <String, dynamic>{'role': 'assistant', 'content': partial},
              ],
              _veniceConfig(),
            )
            .toList();

        final wire = adapter.lastCompletionWireBody!;
        expect(wire, isNot(contains(partial)));
        expect(wire, isNot(contains(userTurn)));

        final decrypted = adapter.enclaveDecryptedMessages;
        expect(decrypted, hasLength(2));
        expect(decrypted[0]['role'], 'system');
        // Earlier history is folded into the single merged system message;
        // the partial reply is not in the history.
        expect(decrypted[0]['content'], contains('sys'));
        expect(decrypted[0]['content'], contains('Assistant: $priorAssistant'));
        expect(decrypted[0]['content'], isNot(contains(partial)));
        // The final user turn carries the user request and the partial reply
        // with a continue-from-here instruction.
        final finalUser = decrypted[1]['content']!;
        expect(decrypted[1]['role'], 'user');
        expect(finalUser, startsWith(userTurn));
        expect(finalUser, contains('Continue it from exactly where it stops'));
        expect(finalUser, endsWith(partial));
        expect(finalUser, isNot(contains('Continue the conversation naturally')));
      },
    );

    test(
      'R29: continuing an assistant reply with no user turn after it',
      () async {
        const partial = 'ONLY_PARTIAL_REPLY_4';
        adapter.contentChunks = <String>['more'];

        await service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'hello'},
                <String, dynamic>{'role': 'assistant', 'content': 'first'},
                <String, dynamic>{'role': 'assistant', 'content': partial},
              ],
              _veniceConfig(),
            )
            .toList();

        final finalUser = adapter.enclaveDecryptedMessages.last['content']!;
        expect(finalUser, startsWith('Your reply so far is below.'));
        expect(finalUser, endsWith(partial));
        expect(
          adapter.enclaveDecryptedMessages.first['content'],
          allOf(contains('User: hello'), contains('Assistant: first')),
        );
      },
    );

    test(
      'R9: assistant-history folding is always on and stored opt-outs from older builds are ignored',
      () async {
        const assistantMsg = 'Prior confidential assistant reply 7741';

        // A config saved (or restored from a backup) with every Venice
        // protection switched off must still load as strict E2EE.
        final restored = LLMConfig.fromJson(<String, dynamic>{
          ..._veniceConfig().toJson(),
          'apiKey': 'venice-secret-test-key-1234',
          'apiUrl': 'https://api.venice.ai/api/v1',
          'veniceE2eeEnabled': false,
          'veniceStrictE2ee': false,
          'veniceRequireE2ee': false,
          'veniceFoldAssistantHistory': false,
          'veniceAutoVerifySignatures': false,
        });
        expect(restored.provider, LLMProvider.venice);
        expect(restored.veniceE2eeEnabled, isTrue);
        expect(restored.veniceStrictE2ee, isTrue);
        expect(restored.veniceRequireE2ee, isTrue);
        expect(restored.veniceFoldAssistantHistory, isTrue);
        expect(restored.veniceAutoVerifySignatures, isTrue);
        final rewritten = restored.toJson();
        for (final key in const <String>[
          'veniceE2eeEnabled',
          'veniceStrictE2ee',
          'veniceRequireE2ee',
          'veniceFoldAssistantHistory',
          'veniceAutoVerifySignatures',
        ]) {
          expect(rewritten[key], isTrue, reason: key);
        }

        await service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{
                  'role': 'assistant',
                  'content': assistantMsg,
                  'leaked_extra': 'should-never-appear',
                },
                <String, dynamic>{'role': 'user', 'content': 'Next question'},
              ],
              restored,
            )
            .toList();

        expect(
          service.veniceSecurityState.value.hasPlaintextAssistantHistory,
          isFalse,
        );
        expect(adapter.lastCompletionWireBody, isNot(contains(assistantMsg)));
        expect(
          adapter.lastCompletionWireBody,
          isNot(contains('should-never-appear')),
        );
      },
    );

    test('H2: rejects tool/non-standard roles fail-closed in E2EE mode', () async {
      await expectLater(
        service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'tool', 'content': 'Tool output'},
                <String, dynamic>{'role': 'user', 'content': 'Hi'},
              ],
              _veniceConfig(),
            )
            .toList(),
        throwsA(
          isA<VeniceE2eeSecurityException>().having(
            (e) => e.code,
            'code',
            'unsupported_role',
          ),
        ),
      );
      expect(adapter.chatCompletionsCount, 0);
    });

    test(
      'R1: strict mode REJECTS unchained quotes before sending; full verified PCK chain passes as locallyVerifiedChain',
      () async {
        // 1. Unchained quote MUST fail closed in strict mode (zero completions sent)
        adapter.includeFullPckChain = false;
        service.clearVeniceAttestationCache(resetSecurityState: true);
        await expectLater(
          service
              .generateStreamWithReasoning(
                const <Map<String, dynamic>>[
                  <String, dynamic>{'role': 'user', 'content': 'Must not send'},
                ],
                _veniceConfig(),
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
        expect(adapter.chatCompletionsCount, 0);

        // 2. Full PCK chain passes
        adapter.includeFullPckChain = true;
        service.clearVeniceAttestationCache(resetSecurityState: true);
        await service.generateWithReasoning(
          const <Map<String, dynamic>>[
            <String, dynamic>{'role': 'user', 'content': 'Full chain check'},
          ],
          _veniceConfig(),
        );

        final sec = service.veniceSecurityState.value;
        expect(sec.status, VeniceSecurityStatus.e2eeVerified);
        expect(
          sec.trustLevel,
          VeniceAttestationTrustLevel.locallyVerifiedChain,
        );
        expect(sec.attestation?.pckCertChainVerified, isTrue);
      },
    );

    test(
      'M2: Venice refuses silent plaintext fallback for non-E2EE models and when /models drops supportsE2EE or fails',
      () async {
        // 1. Non-E2EE model ID (does not contain "e2ee") MUST fail closed
        await expectLater(
          service
              .generateStreamWithReasoning(
                const <Map<String, dynamic>>[
                  <String, dynamic>{'role': 'user', 'content': 'Must not downgrade'},
                ],
                _veniceConfig(model: 'llama-3.3-70b'),
              )
              .toList(),
          throwsA(
            isA<VeniceE2eeSecurityException>().having(
              (e) => e.code,
              'code',
              'e2ee_not_supported',
            ),
          ),
        );
        expect(adapter.chatCompletionsCount, 0);

        // 2. /models drops supportsE2EE on an E2EE model -> fail closed
        adapter.dropSupportsE2ee = true;
        final freshService = LLMService(dio: Dio()..httpClientAdapter = adapter);
        await expectLater(
          freshService
              .generateStreamWithReasoning(
                const <Map<String, dynamic>>[
                  <String, dynamic>{'role': 'user', 'content': 'Dropped capability'},
                ],
                _veniceConfig(),
              )
              .toList(),
          throwsA(
            isA<VeniceE2eeSecurityException>().having(
              (e) => e.code,
              'code',
              'e2ee_not_supported',
            ),
          ),
        );
        expect(adapter.chatCompletionsCount, 0);

        // 3. /models returns HTTP 500 -> fail closed
        adapter.dropSupportsE2ee = false;
        adapter.modelsEndpointFails = true;
        final failModelsService =
            LLMService(dio: Dio()..httpClientAdapter = adapter);
        await expectLater(
          failModelsService
              .generateStreamWithReasoning(
                const <Map<String, dynamic>>[
                  <String, dynamic>{'role': 'user', 'content': 'Models failed'},
                ],
                _veniceConfig(),
              )
              .toList(),
          throwsA(
            isA<VeniceE2eeSecurityException>().having(
              (e) => e.code,
              'code',
              'capabilities_fetch_failed',
            ),
          ),
        );
        expect(adapter.chatCompletionsCount, 0);
      },
    );

    test(
      'R3: strict streaming enforces signature before yielding ANY chunk (rogue, 404, timeout, replay, missing id all throw & yield nothing)',
      () async {
        adapter.autoIncrementCompletionId = true;
        Future<List<LLMStreamChunk>> collectExpectingThrow(
          LLMConfig config,
          String expectedCode,
        ) async {
          final yielded = <LLMStreamChunk>[];
          Object? caught;
          try {
            await for (final chunk in service.generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Strict stream test'},
              ],
              config,
            )) {
              yielded.add(chunk);
            }
          } catch (e) {
            caught = e;
          }
          expect(
            caught,
            isA<VeniceE2eeSecurityException>().having(
              (e) => e.code,
              'code',
              expectedCode,
            ),
          );
          return yielded;
        }

        // 1. Rogue signer -> throws AND yields ZERO chunks!
        adapter.signatureBehavior = _SignatureBehavior.rogueSigner;
        final rogueYielded = await collectExpectingThrow(
          _veniceConfig(),
          'signature_verification_failed',
        );
        expect(rogueYielded, isEmpty);
        expect(
          service.veniceSecurityState.value.signatureStatus,
          VeniceSignatureStatus.failed,
        );
        expect(
          service.veniceSecurityState.value.status,
          VeniceSecurityStatus.failed,
        );

        // 2. HTTP 404 -> throws AND yields ZERO chunks!
        adapter.signatureBehavior = _SignatureBehavior.http404;
        final notFoundYielded = await collectExpectingThrow(
          _veniceConfig(),
          'signature_verification_error',
        );
        expect(notFoundYielded, isEmpty);
        expect(
          service.veniceSecurityState.value.status,
          VeniceSecurityStatus.failed,
        );
        expect(
          service.veniceSecurityState.value.signatureStatus,
          VeniceSignatureStatus.error,
        );

        // 3. Network timeout -> throws AND yields ZERO chunks!
        adapter.signatureBehavior = _SignatureBehavior.timeout;
        final timeoutYielded = await collectExpectingThrow(
          _veniceConfig(),
          'signature_verification_error',
        );
        expect(timeoutYielded, isEmpty);
        expect(
          service.veniceSecurityState.value.status,
          VeniceSecurityStatus.failed,
        );

        // 4. Replay of signature from a DIFFERENT request body -> throws AND yields ZERO chunks!
        adapter.signatureBehavior = _SignatureBehavior.replayWrongRequest;
        final replayYielded = await collectExpectingThrow(
          _veniceConfig(),
          'signature_verification_failed',
        );
        expect(replayYielded, isEmpty);

        // 5. Missing SSE completion ID -> throws AND yields ZERO chunks!
        adapter.signatureBehavior = _SignatureBehavior.valid;
        adapter.omitCompletionId = true;
        final missingIdYielded = await collectExpectingThrow(
          _veniceConfig(),
          'missing_completion_id',
        );
        expect(missingIdYielded, isEmpty);
        adapter.omitCompletionId = false;

        // 7. Non-streaming strict 404 also throws (never passes silently)
        adapter.signatureBehavior = _SignatureBehavior.http404;
        await expectLater(
          service.generateWithReasoning(
            const <Map<String, dynamic>>[
              <String, dynamic>{'role': 'user', 'content': 'Non-stream 404'},
            ],
            _veniceConfig(),
          ),
          throwsA(
            isA<VeniceE2eeSecurityException>().having(
              (e) => e.code,
              'code',
              'signature_verification_error',
            ),
          ),
        );
      },
    );

    test(
      'R14: badge stays verifying until signature returns and isolates concurrent calls',
      () async {
        // 1. Badge must NOT flip to e2eeVerified before /tee/signature completes
        VeniceSecurityStatus? statusDuringSignatureFetch;
        adapter.signatureBehavior = _SignatureBehavior.valid;
        adapter.onBeforeSignatureResponse = (reqId) async {
          statusDuringSignatureFetch = service.veniceSecurityState.value.status;
        };
        await service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Check badge timing'},
              ],
              _veniceConfig(),
            )
            .toList();
        expect(statusDuringSignatureFetch, VeniceSecurityStatus.verifying);
        expect(
          service.veniceSecurityState.value.status,
          VeniceSecurityStatus.e2eeVerified,
        );
        adapter.onBeforeSignatureResponse = null;

        // 3. Concurrent Venice calls: req 1 (slow, valid) and req 2 (fast, rogue signer)
        //    must verify against their own per-request records with zero cross-contamination!
        adapter.autoIncrementCompletionId = true;
        final gateReq1 = Completer<void>();
        adapter.signatureBehaviorByRequestId['chatcmpl-venice-e2ee-1'] =
            _SignatureBehavior.valid;
        adapter.signatureBehaviorByRequestId['chatcmpl-venice-e2ee-2'] =
            _SignatureBehavior.rogueSigner;
        adapter.onBeforeSignatureResponse = (reqId) async {
          if (reqId == 'chatcmpl-venice-e2ee-1') {
            await gateReq1.future;
          }
        };

        final future1 = service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Concurrent call 1'},
              ],
              _veniceConfig(),
            )
            .toList();
        final future2 = service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Concurrent call 2'},
              ],
              _veniceConfig(),
            )
            .toList();

        // Req 2 fails with rogue signer while Req 1 is still waiting
        await expectLater(
          future2,
          throwsA(
            isA<VeniceE2eeSecurityException>().having(
              (e) => e.code,
              'code',
              'signature_verification_failed',
            ),
          ),
        );
        // Now release Req 1: it MUST still succeed against its own valid signature & request hash!
        gateReq1.complete();
        final chunks1 = await future1;
        expect(chunks1.map((c) => c.content ?? '').join(), 'Hello from TDX enclave!');
        adapter.onBeforeSignatureResponse = null;
        adapter.autoIncrementCompletionId = false;
        adapter.signatureBehaviorByRequestId.clear();
      },
    );

    test(
      'M4: verifyVeniceNvidiaNras validates JWKS signature and binds eat_nonce to attestation.clientNonce',
      () async {
        final config = _veniceConfig();
        await service.verifyVeniceEnclave(config);

        final nrasResult = await service.verifyVeniceNvidiaNras();
        expect(adapter.nrasRequestsCount, 1);
        expect(nrasResult.verified, isTrue);
        expect(nrasResult.signatureVerified, isTrue);
        expect(nrasResult.nonceMatched, isTrue);
        expect(nrasResult.overallResult, isTrue);
        expect(nrasResult.gpuArch, 'HOPPER');
      },
    );

    test(
      'L8: attestation cache is keyed by (baseUrl, model, strict) and clearVeniceAttestationCache resets state',
      () async {
        adapter.autoIncrementCompletionId = true;
        final cfgEndpointA = _veniceConfig(
          apiUrl: 'https://api.venice.ai/api/v1',
        );
        final cfgEndpointB = _veniceConfig(
          apiUrl: 'https://alt.venice.ai/api/v1',
        );

        await service.generateWithReasoning(
          const <Map<String, dynamic>>[
            <String, dynamic>{'role': 'user', 'content': 'First endpoint'},
          ],
          cfgEndpointA,
        );
        expect(adapter.attestationRequestsCount, 1);

        // Same endpoint + same model reuses fresh cached attestation.
        await service.generateWithReasoning(
          const <Map<String, dynamic>>[
            <String, dynamic>{'role': 'user', 'content': 'Same endpoint'},
          ],
          cfgEndpointA,
        );
        expect(adapter.attestationRequestsCount, 1);

        // Different baseUrl + same model MUST NOT reuse endpoint A's attestation!
        await service.generateWithReasoning(
          const <Map<String, dynamic>>[
            <String, dynamic>{'role': 'user', 'content': 'Second endpoint'},
          ],
          cfgEndpointB,
        );
        expect(adapter.attestationRequestsCount, 2);

        // clearVeniceAttestationCache(resetSecurityState: true) resets badge & forces re-attestation.
        service.clearVeniceAttestationCache(resetSecurityState: true);
        expect(
          service.veniceSecurityState.value.status,
          VeniceSecurityStatus.inactive,
        );
        await service.generateWithReasoning(
          const <Map<String, dynamic>>[
            <String, dynamic>{'role': 'user', 'content': 'After clear'},
          ],
          cfgEndpointA,
        );
        expect(adapter.attestationRequestsCount, 3);
      },
    );

    test(
      'testConnection caches capabilities and verifies enclave honestly (disclosing unpinned code identity)',
      () async {
        final message = await service.testConnection(_veniceConfig());
        expect(message, contains('Connected to Venice AI!'));
        expect(message, contains('Found 4 models'));
        expect(message, contains('E2EE hardware attested (code unpinned)'));
        expect(
          service.veniceSecurityState.value.status,
          VeniceSecurityStatus.e2eeVerified,
        );
      },
    );

    test('fail-closed: rejects unencrypted chunk, tampered tag, debug attestation, multimodal, and tool calling',
        () async {
      adapter.corruptionMode = _ChunkCorruptionMode.unencryptedPlaintext;
      await expectLater(
        service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Secret'},
              ],
              _veniceConfig(),
            )
            .toList(),
        throwsA(
          isA<VeniceE2eeSecurityException>().having(
            (e) => e.code,
            'code',
            'unencrypted_or_invalid_chunk',
          ),
        ),
      );

      adapter.corruptionMode = _ChunkCorruptionMode.tamperedAuthTag;
      await expectLater(
        service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Secret'},
              ],
              _veniceConfig(),
            )
            .toList(),
        throwsA(
          isA<VeniceE2eeSecurityException>().having(
            (e) => e.code,
            'code',
            'unencrypted_or_invalid_chunk',
          ),
        ),
      );

      adapter.corruptionMode = _ChunkCorruptionMode.none;
      adapter.debugModeAttestation = true;
      service.clearVeniceAttestationCache(resetSecurityState: true);
      await expectLater(
        service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Never send'},
              ],
              _veniceConfig(),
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

      adapter.debugModeAttestation = false;
      await expectLater(
        service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{
                  'role': 'user',
                  'content': <Map<String, dynamic>>[
                    <String, dynamic>{'type': 'text', 'text': 'Describe image'},
                  ],
                },
              ],
              _veniceConfig(),
            )
            .toList(),
        throwsA(
          isA<VeniceE2eeSecurityException>().having(
            (e) => e.code,
            'code',
            'multimodal_unsupported',
          ),
        ),
      );

      final token = ToolCancellationController().token;
      await expectLater(
        service.generateToolTurn(
          baseMessages: const <Map<String, dynamic>>[
            <String, dynamic>{'role': 'user', 'content': 'Call a tool'},
          ],
          continuationMessages: const <Map<String, dynamic>>[],
          config: _veniceConfig(),
          toolConfiguration: ToolCallingConfiguration.enabled(
            tools: <ToolDefinition>[
              ToolDefinition(
                name: 'get_time',
                description: 'Returns the current time',
                inputSchema: const <String, dynamic>{'type': 'object'},
              ),
            ],
          ),
          adapter: const OpenAiToolCallingAdapter(),
          cancellationToken: token,
        ),
        throwsA(
          isA<ToolProtocolException>().having(
            (e) => e.code,
            'code',
            'e2ee_tools_disabled',
          ),
        ),
      );
    });

    test(
      'Venice model list only offers E2EE models',
      () async {
        final models = await service.getAvailableModels(_veniceConfig());
        // 'fake-e2ee-model' has "e2ee" in its name but does not advertise
        // supportsE2EE, so the name alone must not get it listed.
        expect(models, equals(<String>['e2ee-qwen3-6-35b-a3b']));
        final caps = service.veniceModelCapabilitiesNotifier.value;
        for (final id in models) {
          expect(caps[id]?.supportsE2EE, isTrue, reason: id);
        }
        expect(
          caps.values.where((c) => !c.supportsE2EE).map((c) => c.id),
          everyElement(isNot(isIn(models))),
        );
      },
    );

    test(
      'I-7: ToolGenerationLoop skips Venice instead of throwing e2ee_tools_disabled',
      () {
        expect(
          ToolGenerationLoop.adapterForProvider(LLMProvider.venice),
          isNull,
        );
      },
    );

    test(
      'T-9: manual verifyVeniceEnclave for same model preserves unverified/failed response badge state',
      () async {
        final config = _veniceConfig();
        await service.verifyVeniceEnclave(config);

        // Simulate an earlier reply whose signature remained unverified/error.
        service.veniceSecurityState.value =
            service.veniceSecurityState.value.copyWith(
          status: VeniceSecurityStatus.e2eeUnverifiedResponse,
          lastRequestId: 'chatcmpl-unverified-1',
          signatureStatus: VeniceSignatureStatus.error,
          hasUnverifiedReasoning: true,
        );

        // Manual re-verify of the enclave for the SAME model must not clear
        // the unverified-response status or request ID.
        final reverify = await service.verifyVeniceEnclave(config);
        expect(reverify.policyPassed, isTrue);
        final afterSameModel = service.veniceSecurityState.value;
        expect(
          afterSameModel.status,
          VeniceSecurityStatus.e2eeUnverifiedResponse,
        );
        expect(afterSameModel.lastRequestId, 'chatcmpl-unverified-1');
        expect(afterSameModel.signatureStatus, VeniceSignatureStatus.error);
        expect(afterSameModel.hasUnverifiedReasoning, isTrue);

        // Switching to a different model DOES clear the previous model's
        // signature state.
        final otherModel = config.copyWith(model: 'e2ee-other-model');
        final reverifyOther = await service.verifyVeniceEnclave(otherModel);
        expect(reverifyOther.policyPassed, isTrue);
        final afterOtherModel = service.veniceSecurityState.value;
        expect(afterOtherModel.lastRequestId, isNull);
        expect(afterOtherModel.signatureStatus, VeniceSignatureStatus.none);
        expect(afterOtherModel.hasUnverifiedReasoning, isFalse);
      },
    );

    test(
      'E-6: concurrent Venice requests receive distinct CancelTokens and cancelActiveRequest cancels all',
      () async {
        final completer1 = Completer<void>();
        final completer2 = Completer<void>();
        final seenCancelTokens = <CancelToken>[];
        final startedBoth = Completer<void>();

        final customDio = Dio();
        customDio.httpClientAdapter = _DelegatingCancelAdapter(
          inner: adapter,
          onCompletionsRequest: (options, cancelFuture) async {
            final token = options.cancelToken!;
            seenCancelTokens.add(token);
            if (seenCancelTokens.length == 2 && !startedBoth.isCompleted) {
              startedBoth.complete();
            }
            final gate =
                seenCancelTokens.length == 1 ? completer1 : completer2;
            await Future.any<void>(<Future<void>>[
              gate.future,
              if (cancelFuture != null) cancelFuture,
            ]);
            throw DioException.requestCancelled(
              requestOptions: options,
              reason: 'cancelled',
            );
          },
        );

        final concurrentService = LLMService(
          dio: customDio,
          veniceTrustedRootFingerprints: <String>{
            adapter.testRootFingerprint,
          },
          veniceVerificationClock: () => DateTime.utc(2026, 6, 1),
        );

        final config = _veniceConfig();
        await concurrentService.fetchVeniceModelCapabilities(config);

        final req1 = concurrentService
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'First'},
              ],
              config,
            )
            .toList()
            .then<Object?>((v) => v, onError: (Object e) => e);
        final req2 = concurrentService
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Second'},
              ],
              config,
            )
            .toList()
            .then<Object?>((v) => v, onError: (Object e) => e);

        await startedBoth.future.timeout(const Duration(seconds: 5));
        expect(seenCancelTokens, hasLength(2));
        expect(identical(seenCancelTokens[0], seenCancelTokens[1]), isFalse);

        concurrentService.cancelActiveRequest();
        expect(seenCancelTokens[0].isCancelled, isTrue);
        expect(seenCancelTokens[1].isCancelled, isTrue);

        if (!completer1.isCompleted) completer1.complete();
        if (!completer2.isCompleted) completer2.complete();
        await Future.wait(<Future<Object?>>[req1, req2]);
      },
    );

    test(
      'E-9: hash-only verification record supports verifyLastVeniceSignature re-check',
      () async {
        final config = _veniceConfig();
        final chunks = await service
            .generateStreamWithReasoning(
              const <Map<String, dynamic>>[
                <String, dynamic>{'role': 'user', 'content': 'Hash check'},
              ],
              config,
            )
            .toList();
        expect(chunks.map((c) => c.content).join(), isNotEmpty);

        // Manual re-verify uses the stored hash-only record.
        final recheck = await service.verifyLastVeniceSignature(config);
        expect(recheck.verified, isTrue);
        expect(recheck.status, VeniceSignatureStatus.verified);
      },
    );

    test('T-7: Venice attestation cache TTL is 60 seconds', () {
      expect(LLMService.veniceAttestationTtl, const Duration(seconds: 60));
    });
  });
}

class _DelegatingCancelAdapter implements HttpClientAdapter {
  final HttpClientAdapter inner;
  final Future<ResponseBody> Function(
    RequestOptions options,
    Future<void>? cancelFuture,
  ) onCompletionsRequest;

  _DelegatingCancelAdapter({
    required this.inner,
    required this.onCompletionsRequest,
  });

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) {
    if (options.path.endsWith('/chat/completions') &&
        options.method == 'POST') {
      return onCompletionsRequest(options, cancelFuture);
    }
    return inner.fetch(options, requestStream, cancelFuture);
  }

  @override
  void close({bool force = false}) => inner.close(force: force);
}
