import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as dart_crypto;
import 'package:dio/dio.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
import 'package:native_tavern/domain/services/venice/venice_tee_service.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/providers/venice_security_providers.dart';
import 'package:native_tavern/presentation/screens/ai_config/ai_config_screen.dart';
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

String _b64UrlNoPad(Uint8List bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

ASN1Object _asn1Explicit(int tag, ASN1Object inner) =>
    ASN1Object(tag: tag)..valueBytes = inner.encode();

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

Uint8List _signP256Der(Uint8List msg, BigInt d) {
  final domain = ECCurve_secp256r1();
  final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
    ..init(true, PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(d, domain)));
  final sig = signer.generateSignature(msg) as ECSignature;
  return ASN1Sequence(
    elements: <ASN1Object>[ASN1Integer(sig.r), ASN1Integer(sig.s)],
  ).encode();
}

Uint8List _buildV3Cert({
  required int serial,
  required String issuerCn,
  required String subjectCn,
  required BigInt subjectD,
  required BigInt issuerD,
  required bool isCa,
}) {
  final domain = ECCurve_secp256r1();
  final subPub = (domain.G * subjectD)!.getEncoded(false);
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
      ASN1BitString(stringValues: subPub),
    ],
  );
  final bc = ASN1Sequence(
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
  final ku = ASN1Sequence(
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
      _asn1Explicit(0xA3, ASN1Sequence(elements: <ASN1Object>[bc, ku])),
    ],
  );
  final sigDer = _signP256Der(tbs.encode(), issuerD);
  return ASN1Sequence(
    elements: <ASN1Object>[tbs, sigAlg, ASN1BitString(stringValues: sigDer)],
  ).encode();
}

({Uint8List quoteBytes, String rootFingerprint}) _buildChainedTdxQuote({
  required String signingAddressHex,
  required String clientNonceHex,
}) {
  const headerSize = 48;
  const bodySize = 584;
  final domain = ECCurve_secp256r1();
  final attD = BigInt.parse(
    '5000000000000000000000000000000000000000000000000000000000000007',
    radix: 16,
  );
  final rootD = BigInt.parse(
    '5000000000000000000000000000000000000000000000000000000000000001',
    radix: 16,
  );
  final leafD = BigInt.parse(
    '5000000000000000000000000000000000000000000000000000000000000002',
    radix: 16,
  );
  final attPubXY = (domain.G * attD)!.getEncoded(false).sublist(1);
  final rootDer = _buildV3Cert(
    serial: 1,
    issuerCn: 'Widget Root CA',
    subjectCn: 'Widget Root CA',
    subjectD: rootD,
    issuerD: rootD,
    isCa: true,
  );
  final leafDer = _buildV3Cert(
    serial: 2,
    issuerCn: 'Widget Root CA',
    subjectCn: 'Widget PCK Leaf',
    subjectD: leafD,
    issuerD: rootD,
    isCa: false,
  );
  final rootFp =
      VeniceE2eeCrypto.bytesToHex(VeniceE2eeCrypto.sha256Bytes(rootDer));

  final qeAuthData = Uint8List.fromList(utf8.encode('widget-qe-auth'));
  final qeReport = Uint8List(384);
  final binding = VeniceE2eeCrypto.sha256Bytes(
    Uint8List.fromList(<int>[...attPubXY, ...qeAuthData]),
  );
  qeReport.setRange(320, 352, binding);
  final qeSigner = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
    ..init(true, PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(leafD, domain)));
  final qeSigObj = qeSigner.generateSignature(qeReport) as ECSignature;
  final qeSig = Uint8List(64)
    ..setRange(0, 32, _bigIntToFixedBytes(qeSigObj.r, 32))
    ..setRange(32, 64, _bigIntToFixedBytes(qeSigObj.s, 32));

  final pem =
      '-----BEGIN CERTIFICATE-----\n${base64.encode(leafDer)}\n-----END CERTIFICATE-----\n'
      '-----BEGIN CERTIFICATE-----\n${base64.encode(rootDer)}\n-----END CERTIFICATE-----\n';
  final pemBytes = Uint8List.fromList(utf8.encode(pem));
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

  bytes[headerSize + 120] = 0x00; // non-debug TD
  bytes.fillRange(headerSize + 136, headerSize + 184, 0xab); // mrtd
  bytes.fillRange(headerSize + 328, headerSize + 376, 0x10); // rtmr0
  bytes.fillRange(headerSize + 376, headerSize + 424, 0x20); // rtmr1
  bytes.fillRange(headerSize + 424, headerSize + 472, 0x30); // rtmr2
  bytes.fillRange(headerSize + 472, headerSize + 520, 0x40); // rtmr3

  final addrBytes = VeniceE2eeCrypto.parseHex(signingAddressHex)!;
  bytes.setRange(
      headerSize + 520, headerSize + 520 + addrBytes.length, addrBytes);
  final nonceBytes = VeniceE2eeCrypto.parseHex(clientNonceHex);
  if (nonceBytes != null && nonceBytes.length == 32) {
    bytes.setRange(headerSize + 552, headerSize + 584, nonceBytes);
  }

  const sigLenOffset = headerSize + bodySize;
  view.setUint32(sigLenOffset, sigLength, Endian.little);
  const sigOffset = sigLenOffset + 4;

  final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
    ..init(true, PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(attD, domain)));
  final ecSig = signer.generateSignature(
    Uint8List.fromList(bytes.sublist(0, sigLenOffset)),
  ) as ECSignature;

  bytes.setRange(sigOffset, sigOffset + 32, _bigIntToFixedBytes(ecSig.r, 32));
  bytes.setRange(
      sigOffset + 32, sigOffset + 64, _bigIntToFixedBytes(ecSig.s, 32));
  bytes.setRange(sigOffset + 64, sigOffset + 128, attPubXY);
  view.setUint16(sigOffset + 128, 6, Endian.little);
  view.setUint32(sigOffset + 130, certData.length, Endian.little);
  bytes.setRange(sigOffset + 134, sigOffset + 134 + certData.length, certData);
  return (quoteBytes: bytes, rootFingerprint: rootFp);
}

Uint8List _buildSignedTdxQuote({
  required String signingAddressHex,
  required String clientNonceHex,
}) {
  return _buildChainedTdxQuote(
    signingAddressHex: signingAddressHex,
    clientNonceHex: clientNonceHex,
  ).quoteBytes;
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
    '3334567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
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

class _WidgetTestVeniceAdapter implements HttpClientAdapter {
  final VeniceEphemeralKeyPair enclaveKp;
  late final String enclaveAddress;
  final BigInt nrasPrivD = BigInt.parse(
    '600000000000000000000000000000000000000000000000'
    '000000000000000000000000000000000000000000000009',
    radix: 16,
  );
  late final Uint8List nrasPubXY;
  late final String rootFingerprint;
  String lastCompletionWireBody = '';
  int attestCalls = 0;
  int signatureCalls = 0;
  int nrasCalls = 0;

  _WidgetTestVeniceAdapter()
      : enclaveKp = VeniceE2eeCrypto.generateEphemeralKeyPair() {
    enclaveAddress =
        VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp.publicKeyHex)!;
    final p384 = ECCurve_secp384r1();
    nrasPubXY = Uint8List.fromList((p384.G * nrasPrivD)!.getEncoded(false).sublist(1));
    rootFingerprint = _buildChainedTdxQuote(
      signingAddressHex: enclaveAddress,
      clientNonceHex: 'aa' * 32,
    ).rootFingerprint;
  }

  void dispose() => enclaveKp.dispose();

  ResponseBody _json(Object payload) {
    return ResponseBody.fromString(
      jsonEncode(payload),
      200,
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
            'kid': 'widget-nras-key',
          }),
        ),
      ),
    );
    final payloadB64 = _b64UrlNoPad(
      Uint8List.fromList(utf8.encode(jsonEncode(claims))),
    );
    final p384 = ECCurve_secp384r1();
    final signer = ECDSASigner(SHA384Digest(), HMac(SHA384Digest(), 128))
      ..init(
        true,
        PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(nrasPrivD, p384)),
      );
    final sig = signer.generateSignature(
      Uint8List.fromList(ascii.encode('$headerB64.$payloadB64')),
    ) as ECSignature;
    final rawSig = Uint8List(96)
      ..setRange(0, 48, _bigIntToFixedBytes(sig.r, 48))
      ..setRange(48, 96, _bigIntToFixedBytes(sig.s, 48));
    return '$headerB64.$payloadB64.${_b64UrlNoPad(rawSig)}';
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

    if (options.uri.host == 'nras.attestation.nvidia.com' &&
        options.uri.path == '/.well-known/jwks.json') {
      return _json(<String, dynamic>{
        'keys': <Map<String, dynamic>>[
          <String, dynamic>{
            'kty': 'EC',
            'crv': 'P-384',
            'kid': 'widget-nras-key',
            'x': _b64UrlNoPad(Uint8List.fromList(nrasPubXY.sublist(0, 48))),
            'y': _b64UrlNoPad(Uint8List.fromList(nrasPubXY.sublist(48))),
          },
        ],
      });
    }

    if (options.uri.host == 'nras.attestation.nvidia.com') {
      nrasCalls++;
      final body = jsonDecode(rawBody ?? '{}') as Map<String, dynamic>;
      final jwt = _signNrasJwt(<String, dynamic>{
        'iss': 'https://nras.attestation.nvidia.com',
        'exp': DateTime.utc(2026, 6, 2).millisecondsSinceEpoch ~/ 1000,
        'x-nvidia-overall-att-result': true,
        'eat_nonce': body['nonce'] ?? '',
        'hwmodel': 'HOPPER',
      });
      return _json(<dynamic>[
        <dynamic>['JWT', jwt],
      ]);
    }

    if (options.uri.path.endsWith('/models')) {
      return _json(<String, dynamic>{
        'data': <Map<String, dynamic>>[
          <String, dynamic>{
            'id': 'e2ee-qwen3-6-35b-a3b',
            'model_spec': <String, dynamic>{
              'privacy': 'private',
              'capabilities': <String, dynamic>{
                'supportsE2EE': true,
                'supportsTeeAttestation': true,
              },
            },
          },
        ],
      });
    }

    if (options.uri.path.endsWith('/tee/attestation')) {
      attestCalls++;
      final nonce = options.queryParameters['nonce']?.toString() ?? '';
      final model = options.queryParameters['model']?.toString() ?? '';
      return _json(<String, dynamic>{
        'verified': true,
        'nonce': nonce,
        'model': model,
        'tee_provider': 'phala-tdx',
        'signing_key': enclaveKp.publicKeyHex,
        'signing_address': '0x$enclaveAddress',
        'intel_quote': base64.encode(
          _buildSignedTdxQuote(
            signingAddressHex: enclaveAddress,
            clientNonceHex: nonce,
          ),
        ),
        'nvidia_payload': jsonEncode(<String, dynamic>{
          'nonce': nonce,
          'arch': 'HOPPER',
          'evidence_list': <Map<String, dynamic>>[
            <String, dynamic>{
              'certificate': 'cert',
              'evidence': 'ev',
              'arch': 'HOPPER',
            },
          ],
        }),
        'server_verification': <String, dynamic>{
          'tdx': <String, dynamic>{'valid': true},
          'nvidia': <String, dynamic>{'valid': true},
          'nonceBinding': <String, dynamic>{'bound': true},
          'signingAddressBinding': <String, dynamic>{'bound': true},
        },
      });
    }

    if (options.uri.path.endsWith('/chat/completions')) {
      lastCompletionWireBody = rawBody ?? '';
      final clientPub =
          options.headers['X-Venice-TEE-Client-Pub-Key']?.toString() ?? '';
      final enc = VeniceE2eeCrypto.encryptMessage('Verified reply', clientPub);
      final sse = StringBuffer()
        ..writeln(
          'data: ${jsonEncode(<String, dynamic>{
            'id': 'chatcmpl-widget-99',
            'choices': <Map<String, dynamic>>[
              <String, dynamic>{
                'delta': <String, dynamic>{'content': enc},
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

    if (options.uri.path.endsWith('/tee/signature')) {
      signatureCalls++;
      final hashPair =
          '${dart_crypto.sha256.convert(utf8.encode(lastCompletionWireBody))}:'
          '${dart_crypto.sha256.convert(utf8.encode('Verified reply'))}';
      final sig = _signEip191(hashPair, enclaveKp.privateKey);
      return _json(<String, dynamic>{
        'text': hashPair,
        'signature': sig,
        'signing_address': '0x$enclaveAddress',
      });
    }

    return ResponseBody.fromString('not found', 404);
  }

  @override
  void close({bool force = false}) {}
}

const _testVeniceConfig = LLMConfig(
  provider: LLMProvider.venice,
  model: 'e2ee-qwen3-6-35b-a3b',
  apiKey: 'venice-test-key-987654',
  apiUrl: 'https://api.venice.ai/api/v1',
);

void main() {
  group('VeniceSecurityBadge honest wording & status tests', () {
    testWidgets('R2: renders green E2EE Verified ONLY when locallyVerifiedChain AND measurementsPinnedAndVerified; shows TDX Attested when unpinned',
        (tester) async {
      final service = LLMService();
      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.e2eeVerified,
        modelId: 'e2ee-qwen3-6-35b-a3b',
        signatureStatus: VeniceSignatureStatus.verified,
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
          policyPassed: true,
          fetchedAt: DateTime.utc(2026, 12, 4),
        ),
        updatedAt: DateTime.now().toUtc(),
      );

      var tapped = false;
      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            llmServiceProvider.overrideWithValue(service),
          ],
          child: MaterialApp(
            theme: AppTheme.darkTheme,
            home: Scaffold(
              body: Center(
                child: VeniceSecurityBadge(onTap: () => tapped = true),
              ),
            ),
          ),
        ),
      );

      final badgeFinder = find.byKey(const Key('venice-security-badge'));
      expect(badgeFinder, findsOneWidget);
      // Unpinned code identity MUST NOT claim green "E2EE Verified"
      expect(find.text('TDX Attested'), findsOneWidget);
      expect(find.text('E2EE Verified'), findsNothing);

      // With measurementsPinnedAndVerified=true -> green "E2EE Verified"
      service.veniceSecurityState.value = service.veniceSecurityState.value.copyWith(
        attestation: service.veniceSecurityState.value.attestation!
            .copyWith(measurementsPinnedAndVerified: true),
      );
      await tester.pump();
      expect(find.text('E2EE Verified'), findsOneWidget);
      final icon = tester.widget<Icon>(find.byIcon(Icons.verified_user));
      expect(icon.color, const Color(0xFF22C55E));

      await tester.tap(badgeFinder);
      expect(tapped, isTrue);

      // R14: Unverified response overrides verified badge to amber "Unverified Response"
      service.veniceSecurityState.value = service.veniceSecurityState.value.copyWith(
        lastRequestId: 'chatcmpl-unverified',
        signatureStatus: VeniceSignatureStatus.unverified,
      );
      await tester.pump();
      expect(find.text('Unverified Response'), findsOneWidget);
      expect(find.text('E2EE Verified'), findsNothing);
    });

    testWidgets('renders E2EE Active (NEVER bare E2EE Verified) for locallyBoundUnchained',
        (tester) async {
      final service = LLMService();
      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.e2eeActive,
        modelId: 'e2ee-qwen3-6-35b-a3b',
        attestation: VeniceAttestationResult(
          serverVerified: true,
          nonce: 'a' * 64,
          clientNonce: 'a' * 64,
          attestedModel: 'e2ee-qwen3-6-35b-a3b',
          keyBoundLocally: true,
          nonceBoundLocally: true,
          nonceBindingMethod: 'raw',
          trustLevel: VeniceAttestationTrustLevel.locallyBoundUnchained,
          policyPassed: true,
          fetchedAt: DateTime.utc(2026, 12, 4),
        ),
        updatedAt: DateTime.now().toUtc(),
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

      expect(find.text('E2EE Active'), findsOneWidget);
      expect(find.text('E2EE Verified'), findsNothing);
    });

    testWidgets('renders RED Signature Failed when signatureStatus == failed',
        (tester) async {
      final service = LLMService();
      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.failed,
        signatureStatus: VeniceSignatureStatus.failed,
        modelId: 'e2ee-qwen3-6-35b-a3b',
        errorMessage: 'Recovered signer address does not match attested enclave key',
        updatedAt: DateTime.now().toUtc(),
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

      expect(find.text('Signature Failed'), findsOneWidget);
      final icon = tester.widget<Icon>(find.byIcon(Icons.gpp_bad));
      expect(icon.color, const Color(0xFFEF4444));
    });

    testWidgets('renders amber TEE-only and red E2EE Failed states',
        (tester) async {
      final service = LLMService();
      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.teeOnlyPlaintext,
        modelId: 'tee-llama-3-3-70b',
        updatedAt: DateTime.now().toUtc(),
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

      expect(find.text('TEE'), findsOneWidget);

      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.failed,
        modelId: 'e2ee-qwen3-6-35b-a3b',
        errorMessage: 'TDX quote debug mode enabled',
        updatedAt: DateTime.now().toUtc(),
      );
      await tester.pump();
      expect(find.text('E2EE Failed'), findsOneWidget);
    });
  });

  group('L8: VeniceSecurityStateProvider resets badge on config changes', () {
    test('clears attestation cache and resets badge when model, apiUrl, provider, or apiKey changes',
        () {
      final service = LLMService();
      final configProvider = StateProvider<LLMConfig>((_) => _testVeniceConfig);
      final container = ProviderContainer(
        overrides: [
          llmServiceProvider.overrideWithValue(service),
          veniceActiveLlmConfigProvider.overrideWith(
            (ref) => ref.watch(configProvider),
          ),
        ],
      );
      addTearDown(container.dispose);

      // Initialize listener and simulate active E2EE state.
      expect(
        container.read(veniceSecurityStateProvider).status,
        VeniceSecurityStatus.inactive,
      );
      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.e2eeActive,
        modelId: 'e2ee-qwen3-6-35b-a3b',
        updatedAt: DateTime.now().toUtc(),
      );
      expect(
        container.read(veniceSecurityStateProvider).status,
        VeniceSecurityStatus.e2eeActive,
      );

      // 1. Model change -> resets to inactive
      container.read(configProvider.notifier).state =
          _testVeniceConfig.copyWith(model: 'llama-3.3-70b');
      expect(
        container.read(veniceSecurityStateProvider).status,
        VeniceSecurityStatus.inactive,
      );

      // 2. API URL change -> resets to inactive
      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.e2eeVerified,
        updatedAt: DateTime.now().toUtc(),
      );
      container.read(configProvider.notifier).state = _testVeniceConfig
          .copyWith(apiUrl: 'https://other.venice.ai/api/v1');
      expect(
        container.read(veniceSecurityStateProvider).status,
        VeniceSecurityStatus.inactive,
      );

      // 3. API Key change -> resets to inactive
      service.veniceSecurityState.value = VeniceConnectionSecurityState(
        status: VeniceSecurityStatus.e2eeActive,
        updatedAt: DateTime.now().toUtc(),
      );
      container.read(configProvider.notifier).state =
          _testVeniceConfig.copyWith(apiKey: 'rotated-key-999');
      expect(
        container.read(veniceSecurityStateProvider).status,
        VeniceSecurityStatus.inactive,
      );
    });
  });

  group('M5: Cleartext HTTP endpoint warning helper', () {
    test('flags non-localhost http:// URLs and permits localhost & https://', () {
      expect(isInsecureCleartextHttpApiUrl('http://api.example.com/v1'), isTrue);
      expect(isInsecureCleartextHttpApiUrl('http://192.168.1.50:8080/v1'), isTrue);
      expect(isInsecureCleartextHttpApiUrl('http://localhost:8080/v1'), isFalse);
      expect(isInsecureCleartextHttpApiUrl('http://127.0.0.1:11434'), isFalse);
      expect(isInsecureCleartextHttpApiUrl('http://[::1]:8080/v1'), isFalse);
      expect(isInsecureCleartextHttpApiUrl('https://api.venice.ai/api/v1'), isFalse);
      expect(isInsecureCleartextHttpApiUrl(''), isFalse);
    });
  });

  group('VeniceSecurityInspectorSheet widget tests', () {
    late _WidgetTestVeniceAdapter adapter;
    late LLMService service;

    setUp(() {
      adapter = _WidgetTestVeniceAdapter();
      final dio = Dio()..httpClientAdapter = adapter;
      service = LLMService(
        dio: dio,
        veniceTrustedRootFingerprints: <String>{adapter.rootFingerprint},
        veniceVerificationClock: () => DateTime.utc(2026, 6, 1),
      );
    });

    tearDown(() {
      adapter.dispose();
    });

    Future<void> pumpSheet(WidgetTester tester) async {
      await tester.binding.setSurfaceSize(const Size(800, 1000));
      addTearDown(() => tester.binding.setSurfaceSize(null));

      await tester.pumpWidget(
        ProviderScope(
          overrides: [
            llmServiceProvider.overrideWithValue(service),
            veniceActiveLlmConfigProvider.overrideWithValue(_testVeniceConfig),
          ],
          child: MaterialApp(
            theme: AppTheme.darkTheme,
            home: Scaffold(
              body: Builder(
                builder: (context) => Center(
                  child: ElevatedButton(
                    key: const Key('open-venice-sheet'),
                    onPressed: () => VeniceSecurityInspectorSheet.show(context),
                    child: const Text('Open'),
                  ),
                ),
              ),
            ),
          ),
        ),
      );
      await tester.tap(find.byKey(const Key('open-venice-sheet')));
      await tester.pumpAndSettle();
    }

    testWidgets(
      'shows honest E2EE Active scope note, plaintext assistant warning when enabled, and expandable evidence',
      (tester) async {
        final nonceHex = 'a' * 64;
        final quoteBytes = _buildSignedTdxQuote(
          signingAddressHex: adapter.enclaveAddress,
          clientNonceHex: nonceHex,
        );
        final parsed = VeniceTeeService.parseTdxQuote(
          base64.encode(quoteBytes),
        );
        service.veniceSecurityState.value = VeniceConnectionSecurityState(
          status: VeniceSecurityStatus.e2eeActive,
          modelId: 'e2ee-qwen3-6-35b-a3b',
          hasPlaintextAssistantHistory: true,
          signatureStatus: VeniceSignatureStatus.verified,
          modelCapabilities: const VeniceModelCapabilities(
            id: 'e2ee-qwen3-6-35b-a3b',
            privacy: 'private',
            supportsE2EE: true,
            supportsTeeAttestation: true,
          ),
          attestation: VeniceAttestationResult(
            serverVerified: true,
            nonce: nonceHex,
            clientNonce: nonceHex,
            attestedModel: 'e2ee-qwen3-6-35b-a3b',
            teeProvider: 'phala-tdx',
            signingKey: adapter.enclaveKp.publicKeyHex,
            signingAddress: '0x${adapter.enclaveAddress}',
            intelQuote: base64.encode(quoteBytes),
            parsedTdxQuote: parsed,
            keyBoundLocally: true,
            nonceBoundLocally: true,
            nonceBindingMethod: 'raw',
            tdxQuoteSignatureVerified: true,
            trustLevel: VeniceAttestationTrustLevel.locallyBoundUnchained,
            serverVerification: const ServerVerification(
              tdxValid: true,
              nvidiaValid: true,
              nonceBound: true,
              signingAddressBound: true,
            ),
            policyPassed: true,
            fetchedAt: DateTime.utc(2026, 12, 4, 8, 45),
          ),
          lastRequestId: 'chatcmpl-evidence-1',
          encryptedChunksDecrypted: 5,
          updatedAt: DateTime.utc(2026, 12, 4, 8, 45),
        );

        await pumpSheet(tester);

        // Must display E2EE Active + honest scope note (NEVER bare E2EE Verified).
        expect(find.text('E2EE Active'), findsOneWidget);
        expect(find.text('E2EE Verified'), findsNothing);
        expect(
          find.text(VeniceTeeService.unchainedAttestationScopeNote),
          findsAtLeastNWidgets(1),
        );
        expect(
          find.byKey(const Key('venice-plaintext-history-warning')),
          findsOneWidget,
        );

        // Scroll to Technical Evidence and expand it.
        final evidenceHeader = find.text('Technical Evidence');
        await tester.scrollUntilVisible(
          evidenceHeader,
          250,
          scrollable: find.byType(Scrollable),
        );
        await tester.drag(find.byType(ListView), const Offset(0, -250));
        await tester.pumpAndSettle();
        await tester.tap(evidenceHeader);
        await tester.pumpAndSettle();

        expect(find.text('Local Trust Tier'), findsOneWidget);
        expect(find.text('locallyBoundUnchained'), findsOneWidget);
        expect(find.text('TEE Provider'), findsOneWidget);
        expect(find.text('phala-tdx'), findsOneWidget);
      },
    );

    testWidgets(
      'Re-verify Enclave, Verify GPU via NVIDIA NRAS (JWKS), and Verify Last Signature work end-to-end',
      (tester) async {
        await pumpSheet(tester);

        expect(find.text('Not Yet Attested'), findsOneWidget);

        // 1. Tap Re-verify Enclave -> chained quote with unpinned measurements
        //    shows honest "Hardware TDX Attested (Code Unpinned)" (NEVER bare E2EE Verified)
        await tester.tap(find.byKey(const Key('venice-reverify-enclave-button')));
        await tester.pumpAndSettle();

        expect(adapter.attestCalls, 1);
        expect(
          find.text('Hardware TDX Attested (Code Unpinned)'),
          findsOneWidget,
        );
        expect(find.text('E2EE Verified'), findsNothing);

        // 2. Tap Verify GPU via NVIDIA NRAS -> optional & unbound check passes
        await tester.tap(find.byKey(const Key('venice-verify-nras-button')));
        await tester.pumpAndSettle();

        expect(adapter.nrasCalls, 1);
        await tester.drag(find.byType(ListView), const Offset(0, -450));
        await tester.pumpAndSettle();
        expect(
          find.textContaining('Optional NVIDIA NRAS JWKS & nonce check passed'),
          findsOneWidget,
        );

        // 3. Complete an E2EE request (auto-verifies signature) and tap Verify Last Signature.
        await tester.runAsync(() async {
          await service.generateWithReasoning(
            const <Map<String, dynamic>>[
              <String, dynamic>{'role': 'user', 'content': 'Hello'},
            ],
            _testVeniceConfig,
          );
        });
        await tester.pumpAndSettle();

        await tester.drag(find.byType(ListView), const Offset(0, 450));
        await tester.pumpAndSettle();
        final sigButton =
            find.byKey(const Key('venice-verify-signature-button'));
        await tester.ensureVisible(sigButton);
        await tester.pumpAndSettle();
        await tester.tap(sigButton);
        await tester.pumpAndSettle();

        expect(adapter.signatureCalls, greaterThanOrEqualTo(2));
        await tester.drag(find.byType(ListView), const Offset(0, -450));
        await tester.pumpAndSettle();
        expect(find.textContaining('Verified signer'), findsOneWidget);
      },
    );
  });
}
