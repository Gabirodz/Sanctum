import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:drift/native.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
import 'package:native_tavern/domain/services/venice/venice_intel_crl_service.dart';
import 'package:native_tavern/domain/services/venice/venice_tee_service.dart';
import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';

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

Uint8List _bigIntToFixedBytes(BigInt value, int length) {
  final out = Uint8List(length);
  var v = value;
  for (var i = length - 1; i >= 0; i--) {
    out[i] = (v & BigInt.from(0xff)).toInt();
    v >>= 8;
  }
  return out;
}

Uint8List _signEcdsaP256Raw(Uint8List message, _TestEcKey key) {
  final signer = ECDSASigner(SHA256Digest(), HMac(SHA256Digest(), 64))
    ..init(
      true,
      PrivateKeyParameter<ECPrivateKey>(ECPrivateKey(key.d, key.domain)),
    );
  final sig = signer.generateSignature(message) as ECSignature;
  return Uint8List(64)
    ..setRange(0, 32, _bigIntToFixedBytes(sig.r, 32))
    ..setRange(32, 64, _bigIntToFixedBytes(sig.s, 32));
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
  required BigInt serial,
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
  final validity = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1UtcTime(DateTime.utc(2025, 1, 1)),
      ASN1UtcTime(DateTime.utc(2035, 1, 1)),
    ],
  );
  final basicConstraints = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[2, 5, 29, 19]),
      ASN1Boolean(true),
      ASN1OctetString(
        octets: ASN1Sequence(
          elements: isCa ? <ASN1Object>[ASN1Boolean(true)] : <ASN1Object>[],
        ).encode(),
      ),
    ],
  );
  final keyUsageBits = isCa
      ? Uint8List.fromList(<int>[0x06]) // keyCertSign + cRLSign
      : Uint8List.fromList(<int>[0x80]); // digitalSignature
  final keyUsage = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[2, 5, 29, 15]),
      ASN1Boolean(true),
      ASN1OctetString(
        octets: ASN1BitString(stringValues: keyUsageBits).encode(),
      ),
    ],
  );
  final extensions = _asn1Explicit(
    0xA3,
    ASN1Sequence(elements: <ASN1Object>[basicConstraints, keyUsage]),
  );
  final tbs = ASN1Sequence(
    elements: <ASN1Object>[
      _asn1Explicit(0xA0, ASN1Integer(BigInt.from(2))),
      ASN1Integer(serial),
      sigAlg,
      _cnName(issuerCn),
      validity,
      _cnName(subjectCn),
      spki,
      extensions,
    ],
  );
  final tbsDer = tbs.encode();
  final sigDer = _signEcdsaP256Der(tbsDer, issuerKey);
  return ASN1Sequence(
    elements: <ASN1Object>[
      tbs,
      sigAlg,
      ASN1BitString(stringValues: sigDer),
    ],
  ).encode();
}

Uint8List _buildP256CrlDer({
  required String issuerCn,
  required _TestEcKey issuerKey,
  required DateTime thisUpdate,
  required DateTime nextUpdate,
  List<BigInt> revokedSerials = const <BigInt>[],
}) {
  final sigAlg = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[1, 2, 840, 10045, 4, 3, 2]),
    ],
  );
  final tbsElements = <ASN1Object>[
    ASN1Integer(BigInt.from(1)), // v2 CRL
    sigAlg,
    _cnName(issuerCn),
    ASN1UtcTime(thisUpdate),
    ASN1UtcTime(nextUpdate),
  ];
  if (revokedSerials.isNotEmpty) {
    tbsElements.add(
      ASN1Sequence(
        elements: <ASN1Object>[
          for (final serial in revokedSerials)
            ASN1Sequence(
              elements: <ASN1Object>[
                ASN1Integer(serial),
                ASN1UtcTime(thisUpdate),
              ],
            ),
        ],
      ),
    );
  }
  final tbs = ASN1Sequence(elements: tbsElements);
  final tbsDer = tbs.encode();
  final sigDer = _signEcdsaP256Der(tbsDer, issuerKey);
  return ASN1Sequence(
    elements: <ASN1Object>[
      tbs,
      sigAlg,
      ASN1BitString(stringValues: sigDer),
    ],
  ).encode();
}

String _toPem(Uint8List der, String label) {
  final b64 = base64.encode(der);
  final lines = <String>['-----BEGIN $label-----'];
  for (var i = 0; i < b64.length; i += 64) {
    final end = (i + 64 < b64.length) ? i + 64 : b64.length;
    lines.add(b64.substring(i, end));
  }
  lines.add('-----END $label-----');
  return '${lines.join('\n')}\n';
}

({
  Uint8List quoteBytes,
  String rootFingerprint,
  _TestEcKey rootKey,
  _TestEcKey interKey,
  BigInt leafSerial,
  BigInt interSerial,
}) _buildQuoteWithPckChain({
  required String signingAddressHex,
  required String clientNonceHex,
  String interCn = 'Intel SGX PCK Processor CA',
  BigInt? leafSerial,
  BigInt? interSerial,
}) {
  final attKey = _p256Key(1);
  final leafKey = _p256Key(2);
  final interKey = _p256Key(3);
  final rootKey = _p256Key(4);
  final effectiveLeafSerial = leafSerial ?? BigInt.from(0x123456);
  final effectiveInterSerial = interSerial ?? BigInt.from(0x99);

  final rootDer = _buildP256CertDer(
    serial: BigInt.from(1),
    issuerCn: 'Intel SGX Root CA',
    subjectCn: 'Intel SGX Root CA',
    subjectKey: rootKey,
    issuerKey: rootKey,
    isCa: true,
  );
  final interDer = _buildP256CertDer(
    serial: effectiveInterSerial,
    issuerCn: 'Intel SGX Root CA',
    subjectCn: interCn,
    subjectKey: interKey,
    issuerKey: rootKey,
    isCa: true,
  );
  final leafDer = _buildP256CertDer(
    serial: effectiveLeafSerial,
    issuerCn: interCn,
    subjectCn: 'Intel SGX PCK Certificate',
    subjectKey: leafKey,
    issuerKey: interKey,
    isCa: false,
  );
  final pemBundle = utf8.encode(
    '${_toPem(leafDer, 'CERTIFICATE')}'
    '${_toPem(interDer, 'CERTIFICATE')}'
    '${_toPem(rootDer, 'CERTIFICATE')}',
  );

  final qeAuthData = Uint8List.fromList(<int>[0xaa, 0xbb, 0xcc, 0xdd]);
  final qeBindingInput = Uint8List(64 + qeAuthData.length)
    ..setRange(0, 64, attKey.rawXY)
    ..setRange(64, 64 + qeAuthData.length, qeAuthData);
  final qeBindingHash = VeniceE2eeCrypto.sha256Bytes(qeBindingInput);

  final qeReport = Uint8List(384);
  final qeView = ByteData.sublistView(qeReport);
  qeReport.setRange(
    128,
    160,
    VeniceE2eeCrypto.parseHex(VeniceTeeService.intelTdxQeMrSigner)!,
  );
  qeView.setUint16(256, 2, Endian.little); // ISVPRODID
  qeView.setUint16(258, 6, Endian.little); // ISVSVN
  qeReport.setRange(320, 352, qeBindingHash);
  final qeReportSig = _signEcdsaP256Raw(qeReport, leafKey);

  final certData = BytesBuilder(copy: false)
    ..add(qeReport)
    ..add(qeReportSig)
    ..add(
      (ByteData(2)..setUint16(0, qeAuthData.length, Endian.little))
          .buffer
          .asUint8List(),
    )
    ..add(qeAuthData)
    ..add((ByteData(2)..setUint16(0, 5, Endian.little)).buffer.asUint8List())
    ..add(
      (ByteData(4)..setUint32(0, pemBundle.length, Endian.little))
          .buffer
          .asUint8List(),
    )
    ..add(pemBundle);
  final certDataBytes = certData.takeBytes();

  // TDX Quote v4 header (48) + TD report (584) = 632 bytes.
  final headerAndBody = Uint8List(632);
  final hbView = ByteData.sublistView(headerAndBody);
  hbView.setUint16(0, 4, Endian.little);
  hbView.setUint16(2, 2, Endian.little);
  hbView.setUint32(4, 0x81, Endian.little);
  headerAndBody.fillRange(48 + 136, 48 + 184, 0x44); // MRTD
  headerAndBody.setRange(
    48 + 520,
    48 + 540,
    VeniceE2eeCrypto.parseHex(signingAddressHex)!,
  );
  headerAndBody.setRange(
    48 + 552,
    48 + 584,
    VeniceE2eeCrypto.parseHex(clientNonceHex)!,
  );

  final quoteSig = _signEcdsaP256Raw(headerAndBody, attKey);
  final sigBlockLen = 64 + 64 + 6 + certDataBytes.length;
  final fullQuote = BytesBuilder(copy: false)
    ..add(headerAndBody)
    ..add(
      (ByteData(4)..setUint32(0, sigBlockLen, Endian.little))
          .buffer
          .asUint8List(),
    )
    ..add(quoteSig)
    ..add(attKey.rawXY)
    ..add((ByteData(2)..setUint16(0, 6, Endian.little)).buffer.asUint8List())
    ..add(
      (ByteData(4)..setUint32(0, certDataBytes.length, Endian.little))
          .buffer
          .asUint8List(),
    )
    ..add(certDataBytes);

  final rootFp = VeniceE2eeCrypto.bytesToHex(
    VeniceE2eeCrypto.sha256Bytes(rootDer),
  );
  return (
    quoteBytes: fullQuote.takeBytes(),
    rootFingerprint: rootFp,
    rootKey: rootKey,
    interKey: interKey,
    leafSerial: effectiveLeafSerial,
    interSerial: effectiveInterSerial,
  );
}

class _MockCrlAdapter implements HttpClientAdapter {
  Uint8List? pckCrlBytes;
  Uint8List? rootCrlBytes;
  int pckStatus = 200;
  int rootStatus = 200;
  int pckFetches = 0;
  int rootFetches = 0;
  String? lastPckQueryCa;

  // Optional Venice endpoints for end-to-end LLMService test.
  VeniceEphemeralKeyPair? enclaveKp;
  Uint8List? Function(String nonce)? quoteBuilder;
  int chatCompletionRequests = 0;

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    final host = options.uri.host.toLowerCase();
    final path = options.uri.path;

    if (host == 'api.trustedservices.intel.com' && path.endsWith('/pckcrl')) {
      pckFetches++;
      lastPckQueryCa = options.uri.queryParameters['ca'];
      if (pckStatus != 200 || pckCrlBytes == null) {
        return ResponseBody.fromString('error', pckStatus);
      }
      return ResponseBody.fromBytes(
        pckCrlBytes!,
        200,
        headers: const <String, List<String>>{
          Headers.contentTypeHeader: <String>['application/pkix-crl'],
        },
      );
    }

    if (host == 'certificates.trustedservices.intel.com' &&
        path.endsWith('/IntelSGXRootCA.der')) {
      rootFetches++;
      if (rootStatus != 200 || rootCrlBytes == null) {
        return ResponseBody.fromString('error', rootStatus);
      }
      return ResponseBody.fromBytes(
        rootCrlBytes!,
        200,
        headers: const <String, List<String>>{
          Headers.contentTypeHeader: <String>['application/pkix-crl'],
        },
      );
    }

    if (path.endsWith('/models')) {
      return ResponseBody.fromString(
        jsonEncode(<String, dynamic>{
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
        }),
        200,
        headers: const <String, List<String>>{
          Headers.contentTypeHeader: <String>[Headers.jsonContentType],
        },
      );
    }

    if (path.endsWith('/tee/attestation') &&
        enclaveKp != null &&
        quoteBuilder != null) {
      final nonce = options.queryParameters['nonce']?.toString() ?? '';
      final model = options.queryParameters['model']?.toString() ?? '';
      final addr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp!.publicKeyHex)!;
      final q = quoteBuilder!(nonce)!;
      return ResponseBody.fromString(
        jsonEncode(<String, dynamic>{
          'verified': true,
          'nonce': nonce,
          'model': model,
          'tee_provider': 'phala-tdx',
          'signing_key': enclaveKp!.publicKeyHex,
          'signing_address': '0x$addr',
          'intel_quote': base64.encode(q),
        }),
        200,
        headers: const <String, List<String>>{
          Headers.contentTypeHeader: <String>[Headers.jsonContentType],
        },
      );
    }

    if (path.endsWith('/chat/completions')) {
      chatCompletionRequests++;
    }

    return ResponseBody.fromString('not found', 404);
  }

  @override
  void close({bool force = false}) {}
}

void main() {
  final now = DateTime.utc(2026, 6, 1, 12);
  final nextMonth = DateTime.utc(2026, 7, 1, 12);

  group('Intel PCK & Root CA CRL verification (Option A)', () {
    test(
      'verifies valid DER CRLs, caches in SQLCipher DB, skips network while fresh, and handles PEM & hex formats',
      () async {
        final db = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(db.close);
        final store = DatabaseVeniceIntelCrlStore(db);

        final enclaveKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
        addTearDown(enclaveKp.dispose);
        final addr =
            VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp.publicKeyHex)!;
        final nonce = VeniceE2eeCrypto.generateSecureNonceHex(32);

        final built = _buildQuoteWithPckChain(
          signingAddressHex: addr,
          clientNonceHex: nonce,
          interCn: 'Intel SGX PCK Processor CA',
        );
        final parsed = VeniceTeeService.parseTdxQuote(
          base64.encode(built.quoteBytes),
          trustedRootFingerprints: <String>{built.rootFingerprint},
          verificationTime: now,
        );
        expect(parsed, isNotNull);
        expect(parsed!.pckCertChainVerified, isTrue);
        final chainInfo = parsed.pckChainCrlInfo;
        expect(chainInfo, isNotNull);
        expect(chainInfo!.pckCaType, 'processor');
        expect(chainInfo.leafSerialHex, '123456');
        expect(chainInfo.intermediateSerialHex, '99');

        final pckCrlDer = _buildP256CrlDer(
          issuerCn: 'Intel SGX PCK Processor CA',
          issuerKey: built.interKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
          revokedSerials: <BigInt>[BigInt.from(0xdeadbeef)],
        );
        final rootCrlDer = _buildP256CrlDer(
          issuerCn: 'Intel SGX Root CA',
          issuerKey: built.rootKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
        );

        // PEM and hex encodings parse identically to raw DER.
        final pemBytes = Uint8List.fromList(
          utf8.encode(_toPem(pckCrlDer, 'X509 CRL')),
        );
        final hexBytes = Uint8List.fromList(
          utf8.encode(VeniceE2eeCrypto.bytesToHex(pckCrlDer)),
        );
        expect(VeniceIntelCrlService.parseX509Crl(pemBytes)?.revokedSerialsHex,
            contains('deadbeef'));
        expect(VeniceIntelCrlService.parseX509Crl(hexBytes)?.revokedSerialsHex,
            contains('deadbeef'));

        final adapter = _MockCrlAdapter()
          ..pckCrlBytes = pckCrlDer
          ..rootCrlBytes = rootCrlDer;
        final dio = Dio()..httpClientAdapter = adapter;

        // 1. Cold cache -> fetches both CRLs online and caches in DB.
        final first = await VeniceIntelCrlService.verifyPckChainRevocation(
          dio,
          chainInfo: chainInfo,
          store: store,
          verificationTime: now,
        );
        expect(first.passed, isTrue);
        expect(first.fromCache, isFalse);
        expect(first.caType, 'processor');
        expect(first.nextUpdate, nextMonth);
        expect(adapter.pckFetches, 1);
        expect(adapter.rootFetches, 1);
        expect(adapter.lastPckQueryCa, 'processor');

        // 2. Warm cache within 24h -> 0 network calls even with a fresh store instance.
        final reopenedStore = DatabaseVeniceIntelCrlStore(db);
        final second = await VeniceIntelCrlService.verifyPckChainRevocation(
          dio,
          chainInfo: chainInfo,
          store: reopenedStore,
          verificationTime: now.add(const Duration(hours: 6)),
        );
        expect(second.passed, isTrue);
        expect(second.fromCache, isTrue);
        expect(adapter.pckFetches, 1);
        expect(adapter.rootFetches, 1);

        // 3. Soft refresh after 24h while still before nextUpdate: if Intel PCS
        //    is temporarily down (503), safely falls back to valid unexpired cache.
        adapter
          ..pckStatus = 503
          ..rootStatus = 503;
        final softFallback =
            await VeniceIntelCrlService.verifyPckChainRevocation(
          dio,
          chainInfo: chainInfo,
          store: reopenedStore,
          verificationTime: now.add(const Duration(days: 5)),
        );
        expect(softFallback.passed, isTrue);
        expect(softFallback.fromCache, isTrue);
        expect(adapter.pckFetches, 2);
        expect(adapter.rootFetches, 2);

        // 4. Past nextUpdate and Intel PCS unreachable -> FAIL CLOSED.
        final expiredFail =
            await VeniceIntelCrlService.verifyPckChainRevocation(
          dio,
          chainInfo: chainInfo,
          store: reopenedStore,
          verificationTime: nextMonth.add(const Duration(minutes: 1)),
        );
        expect(expiredFail.passed, isFalse);
        expect(expiredFail.error, contains('503'));
      },
    );

    test(
      'fails closed on revoked PCK leaf, revoked intermediate CA, forged signature, or wrong issuer DN',
      () async {
        final enclaveKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
        addTearDown(enclaveKp.dispose);
        final addr =
            VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp.publicKeyHex)!;
        final nonce = VeniceE2eeCrypto.generateSecureNonceHex(32);

        final built = _buildQuoteWithPckChain(
          signingAddressHex: addr,
          clientNonceHex: nonce,
          interCn: 'Intel SGX PCK Platform CA',
        );
        final parsed = VeniceTeeService.parseTdxQuote(
          base64.encode(built.quoteBytes),
          trustedRootFingerprints: <String>{built.rootFingerprint},
          verificationTime: now,
        )!;
        final chainInfo = parsed.pckChainCrlInfo!;
        expect(chainInfo.pckCaType, 'platform');

        final validRootCrl = _buildP256CrlDer(
          issuerCn: 'Intel SGX Root CA',
          issuerKey: built.rootKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
        );

        // 1. Revoked leaf serial -> FAIL CLOSED.
        final revokedLeafCrl = _buildP256CrlDer(
          issuerCn: 'Intel SGX PCK Platform CA',
          issuerKey: built.interKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
          revokedSerials: <BigInt>[built.leafSerial],
        );
        final adapter = _MockCrlAdapter()
          ..pckCrlBytes = revokedLeafCrl
          ..rootCrlBytes = validRootCrl;
        final dio = Dio()..httpClientAdapter = adapter;

        final leafRevoked = await VeniceIntelCrlService.verifyPckChainRevocation(
          dio,
          chainInfo: chainInfo,
          store: MemoryVeniceIntelCrlStore(),
          verificationTime: now,
        );
        expect(leafRevoked.passed, isFalse);
        expect(leafRevoked.revoked, isTrue);
        expect(leafRevoked.error, contains('REVOKED'));

        // 2. Revoked intermediate CA serial in Root CRL -> FAIL CLOSED.
        final validPckCrl = _buildP256CrlDer(
          issuerCn: 'Intel SGX PCK Platform CA',
          issuerKey: built.interKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
        );
        final revokedInterCrl = _buildP256CrlDer(
          issuerCn: 'Intel SGX Root CA',
          issuerKey: built.rootKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
          revokedSerials: <BigInt>[built.interSerial],
        );
        adapter
          ..pckCrlBytes = validPckCrl
          ..rootCrlBytes = revokedInterCrl;

        final interRevoked =
            await VeniceIntelCrlService.verifyPckChainRevocation(
          dio,
          chainInfo: chainInfo,
          store: MemoryVeniceIntelCrlStore(),
          verificationTime: now,
        );
        expect(interRevoked.passed, isFalse);
        expect(interRevoked.revoked, isTrue);
        expect(interRevoked.error, contains('Intermediate CA'));

        // 3. Forged CRL signed by a rogue P-256 key -> FAIL CLOSED.
        final rogueKey = _p256Key(9);
        final forgedPckCrl = _buildP256CrlDer(
          issuerCn: 'Intel SGX PCK Platform CA',
          issuerKey: rogueKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
        );
        adapter
          ..pckCrlBytes = forgedPckCrl
          ..rootCrlBytes = validRootCrl;

        final forgedRes = await VeniceIntelCrlService.verifyPckChainRevocation(
          dio,
          chainInfo: chainInfo,
          store: MemoryVeniceIntelCrlStore(),
          verificationTime: now,
        );
        expect(forgedRes.passed, isFalse);
        expect(forgedRes.error, contains('signature'));

        // 4. Wrong issuer DN -> FAIL CLOSED.
        final wrongIssuerCrl = _buildP256CrlDer(
          issuerCn: 'Intel SGX PCK Processor CA', // mismatch vs Platform CA
          issuerKey: built.interKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
        );
        adapter.pckCrlBytes = wrongIssuerCrl;
        final wrongIssuerRes =
            await VeniceIntelCrlService.verifyPckChainRevocation(
          dio,
          chainInfo: chainInfo,
          store: MemoryVeniceIntelCrlStore(),
          verificationTime: now,
        );
        expect(wrongIssuerRes.passed, isFalse);
        expect(wrongIssuerRes.error, contains('issuer DN'));
      },
    );

    test(
      'LLMService enforceIntelCrl blocks E2EE send and refuses TOFU pinning when PCK cert is revoked',
      () async {
        final enclaveKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
        addTearDown(enclaveKp.dispose);
        final addr =
            VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp.publicKeyHex)!;

        late ({
          Uint8List quoteBytes,
          String rootFingerprint,
          _TestEcKey rootKey,
          _TestEcKey interKey,
          BigInt leafSerial,
          BigInt interSerial,
        }) lastBuilt;

        final initBuilt = _buildQuoteWithPckChain(
          signingAddressHex: addr,
          clientNonceHex: '00' * 32,
        );
        final revokedPckCrl = _buildP256CrlDer(
          issuerCn: 'Intel SGX PCK Processor CA',
          issuerKey: initBuilt.interKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
          revokedSerials: <BigInt>[initBuilt.leafSerial],
        );
        final validRootCrl = _buildP256CrlDer(
          issuerCn: 'Intel SGX Root CA',
          issuerKey: initBuilt.rootKey,
          thisUpdate: now.subtract(const Duration(days: 1)),
          nextUpdate: nextMonth,
        );

        final adapter = _MockCrlAdapter()
          ..enclaveKp = enclaveKp
          ..pckCrlBytes = revokedPckCrl
          ..rootCrlBytes = validRootCrl
          ..quoteBuilder = (nonce) {
            lastBuilt = _buildQuoteWithPckChain(
              signingAddressHex: addr,
              clientNonceHex: nonce,
            );
            return lastBuilt.quoteBytes;
          };

        final service = LLMService(
          dio: Dio()..httpClientAdapter = adapter,
          veniceTrustedRootFingerprints: <String>{initBuilt.rootFingerprint},
          veniceVerificationClock: () => now,
          enforceIntelCrl: true,
        );
        const config = LLMConfig(
          provider: LLMProvider.venice,
          model: 'e2ee-qwen3-6-35b-a3b',
          apiKey: 'test-key',
          apiUrl: 'https://api.venice.ai/api/v1',
        );

        await expectLater(
          service
              .generateStreamWithReasoning(
                const <Map<String, dynamic>>[
                  <String, dynamic>{'role': 'user', 'content': 'Secret'},
                ],
                config,
              )
              .toList(),
          throwsA(isA<VeniceE2eeSecurityException>()),
        );
        expect(adapter.chatCompletionRequests, 0);
        expect(
          service.veniceSecurityState.value.status,
          VeniceSecurityStatus.failed,
        );
        expect(
          service.veniceSecurityState.value.attestation?.intelCrlChecked,
          isFalse,
        );
        // Revoked enclave must never pin a TOFU fingerprint.
        expect(
          await service.veniceTofuPinStore.getPin(
            apiUrl: config.apiUrl,
            modelId: config.model,
          ),
          isNull,
        );
      },
    );

    test(
      'CRL cache global_states key is excluded from backup export and blocked on restore',
      () async {
        final db = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(db.close);
        final store = DatabaseVeniceIntelCrlStore(db);
        await store.write(
          'root_ca',
          CachedIntelCrlEntry(
            derBytes: Uint8List.fromList(<int>[0x30, 0x03, 0x01, 0x01, 0x00]),
            fetchedAt: now,
          ),
        );

        final backupService = DatabaseBackupService(db);
        final exported = await backupService.exportAllData();
        final exportedGlobalStates =
            exported['globalStates'] as Map<String, dynamic>;
        expect(
          exportedGlobalStates.containsKey(VeniceIntelCrlStore.globalStateKey),
          isFalse,
        );

        // Attempting to inject a forged CRL cache entry via backup restore is blocked.
        final targetDb = AppDatabase.forTesting(NativeDatabase.memory());
        addTearDown(targetDb.close);
        final targetBackup = DatabaseBackupService(targetDb);
        await targetBackup.importData(
          data: <String, dynamic>{
            'globalStates': <String, dynamic>{
              VeniceIntelCrlStore.globalStateKey: <String, dynamic>{
                'key': VeniceIntelCrlStore.globalStateKey,
                'value': '{"root_ca":{"derBase64":"AAAA","fetchedAt":"2026-06-01T00:00:00Z"}}',
                'updatedAt': '2026-06-01T00:00:00Z',
              },
            },
          },
          mode: ImportMode.replace,
        );
        final targetStore = DatabaseVeniceIntelCrlStore(targetDb);
        expect(await targetStore.read('root_ca'), isNull);
      },
    );
  });
}
