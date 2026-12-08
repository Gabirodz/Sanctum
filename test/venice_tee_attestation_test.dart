import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
import 'package:native_tavern/domain/services/venice/venice_tee_service.dart';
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

Uint8List _bigIntToUnsignedBytes(BigInt value) {
  if (value == BigInt.zero) return Uint8List.fromList(<int>[0]);
  final bytes = <int>[];
  var v = value;
  while (v > BigInt.zero) {
    bytes.add((v & BigInt.from(0xff)).toInt());
    v >>= 8;
  }
  return Uint8List.fromList(bytes.reversed.toList());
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

_TestEcKey _p256Key(int seed) {
  final domain = ECCurve_secp256r1();
  final d = BigInt.parse(
    '100000000000000000000000000000000000000000000000000000000000000$seed',
    radix: 16,
  );
  return _TestEcKey(domain, d);
}

_TestEcKey _p384Key(int seed) {
  final domain = ECCurve_secp384r1();
  final d = BigInt.parse(
    '200000000000000000000000000000000000000000000000'
    '00000000000000000000000000000000000000000000000$seed',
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
  final seq = ASN1Sequence(
    elements: <ASN1Object>[ASN1Integer(sig.r), ASN1Integer(sig.s)],
  );
  return seq.encode();
}

ASN1Sequence _buildCnName(String commonName) {
  return ASN1Sequence(
    elements: <ASN1Object>[
      ASN1Set(
        elements: <ASN1Object>[
          ASN1Sequence(
            elements: <ASN1Object>[
              ASN1ObjectIdentifier(<int>[2, 5, 4, 3]), // CN
              ASN1PrintableString(stringValue: commonName),
            ],
          ),
        ],
      ),
    ],
  );
}

ASN1Object _asn1Explicit(int tag, ASN1Object inner) {
  final innerBytes = inner.encode();
  return ASN1Object(tag: tag)..valueBytes = innerBytes;
}

ASN1Sequence _buildBasicConstraintsExt({
  required bool isCa,
  int? pathLenConstraint,
}) {
  final seqElements = <ASN1Object>[
    if (isCa) ASN1Boolean(true),
    if (pathLenConstraint != null) ASN1Integer(BigInt.from(pathLenConstraint)),
  ];
  return ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[2, 5, 29, 19]), // basicConstraints
      ASN1Boolean(true),
      ASN1OctetString(octets: ASN1Sequence(elements: seqElements).encode()),
    ],
  );
}

ASN1Sequence _buildKeyUsageExt(int byte0, {int unusedBits = 0}) {
  final ku = ASN1BitString(stringValues: <int>[byte0])
    ..unusedbits = unusedBits;
  return ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[2, 5, 29, 15]), // keyUsage
      ASN1Boolean(true),
      ASN1OctetString(octets: ku.encode()),
    ],
  );
}

Uint8List _buildP256X509CertDer({
  required int serialNumber,
  required String issuerCn,
  required String subjectCn,
  required _TestEcKey subjectKey,
  required _TestEcKey issuerKey,
  required DateTime notBefore,
  required DateTime notAfter,
  bool tamperSignature = false,
  bool isCa = false,
  bool includeBasicConstraints = true,
  int? pathLenConstraint,
  bool includeKeyUsage = true,
  int? keyUsageByte0,
}) {
  final sigAlg = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1ObjectIdentifier(<int>[1, 2, 840, 10045, 4, 3, 2]), // ecdsa-with-SHA256
    ],
  );
  final spki = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1Sequence(
        elements: <ASN1Object>[
          ASN1ObjectIdentifier(<int>[1, 2, 840, 10045, 2, 1]), // id-ecPublicKey
          ASN1ObjectIdentifier(<int>[1, 2, 840, 10045, 3, 1, 7]), // prime256v1
        ],
      ),
      ASN1BitString(stringValues: subjectKey.uncompressedPub),
    ],
  );
  final validity = ASN1Sequence(
    elements: <ASN1Object>[
      ASN1UtcTime(notBefore.toUtc()),
      ASN1UtcTime(notAfter.toUtc()),
    ],
  );

  final extensions = <ASN1Object>[
    if (includeBasicConstraints)
      _buildBasicConstraintsExt(
        isCa: isCa,
        pathLenConstraint: pathLenConstraint,
      ),
    if (includeKeyUsage)
      _buildKeyUsageExt(
        keyUsageByte0 ?? (isCa ? 0x06 : 0x80), // keyCertSign+cRLSign or digitalSignature
      ),
  ];

  final tbs = ASN1Sequence(
    elements: <ASN1Object>[
      _asn1Explicit(0xA0, ASN1Integer(BigInt.from(2))), // X.509 v3
      ASN1Integer(BigInt.from(serialNumber)),
      sigAlg,
      _buildCnName(issuerCn),
      validity,
      _buildCnName(subjectCn),
      spki,
      if (extensions.isNotEmpty)
        _asn1Explicit(0xA3, ASN1Sequence(elements: extensions)),
    ],
  );
  final tbsDer = tbs.encode();
  final sigDer = _signEcdsaP256Der(tbsDer, issuerKey);
  if (tamperSignature) {
    sigDer[sigDer.length - 1] ^= 0xff;
  }

  final cert = ASN1Sequence(
    elements: <ASN1Object>[
      tbs,
      sigAlg,
      ASN1BitString(stringValues: sigDer),
    ],
  );
  return cert.encode();
}

String _derToPem(Uint8List der) {
  final b64 = base64.encode(der);
  return '-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n';
}

class _TestPckChain {
  final _TestEcKey rootKey;
  final _TestEcKey intermediateKey;
  final _TestEcKey leafKey;
  final Uint8List rootDer;
  final Uint8List intermediateDer;
  final Uint8List leafDer;
  final String rootFingerprint;
  final String pemChain;

  _TestPckChain({
    required this.rootKey,
    required this.intermediateKey,
    required this.leafKey,
    required this.rootDer,
    required this.intermediateDer,
    required this.leafDer,
    required this.rootFingerprint,
    required this.pemChain,
  });
}

_TestPckChain _buildTestPckChain({
  bool tamperLeafCertSig = false,
  DateTime? notBefore,
  DateTime? notAfter,
  bool rootIsCa = true,
  bool interIsCa = true,
  bool leafIsCa = false,
  bool interIncludeBasicConstraints = true,
  int? rootPathLenConstraint,
  bool interIncludeKeyUsage = true,
  int? interKeyUsageByte0,
  bool leafIncludeKeyUsage = true,
  int? leafKeyUsageByte0,
}) {
  final nb = notBefore ?? DateTime.utc(2025, 1, 1);
  final na = notAfter ?? DateTime.utc(2030, 1, 1);
  final rootKey = _p256Key(1);
  final interKey = _p256Key(2);
  final leafKey = _p256Key(3);

  final rootDer = _buildP256X509CertDer(
    serialNumber: 1,
    issuerCn: 'Test Intel SGX Root CA',
    subjectCn: 'Test Intel SGX Root CA',
    subjectKey: rootKey,
    issuerKey: rootKey,
    notBefore: nb,
    notAfter: na,
    isCa: rootIsCa,
    pathLenConstraint: rootPathLenConstraint,
  );
  final interDer = _buildP256X509CertDer(
    serialNumber: 2,
    issuerCn: 'Test Intel SGX Root CA',
    subjectCn: 'Test Intel SGX PCK Platform CA',
    subjectKey: interKey,
    issuerKey: rootKey,
    notBefore: nb,
    notAfter: na,
    isCa: interIsCa,
    includeBasicConstraints: interIncludeBasicConstraints,
    includeKeyUsage: interIncludeKeyUsage,
    keyUsageByte0: interKeyUsageByte0,
  );
  final leafDer = _buildP256X509CertDer(
    serialNumber: 3,
    issuerCn: 'Test Intel SGX PCK Platform CA',
    subjectCn: 'Test Intel SGX PCK Leaf',
    subjectKey: leafKey,
    issuerKey: interKey,
    notBefore: nb,
    notAfter: na,
    tamperSignature: tamperLeafCertSig,
    isCa: leafIsCa,
    includeKeyUsage: leafIncludeKeyUsage,
    keyUsageByte0: leafKeyUsageByte0,
  );

  final rootFp = VeniceE2eeCrypto.bytesToHex(VeniceE2eeCrypto.sha256Bytes(rootDer));
  final pemChain = '${_derToPem(leafDer)}${_derToPem(interDer)}${_derToPem(rootDer)}';

  return _TestPckChain(
    rootKey: rootKey,
    intermediateKey: interKey,
    leafKey: leafKey,
    rootDer: rootDer,
    intermediateDer: interDer,
    leafDer: leafDer,
    rootFingerprint: rootFp,
    pemChain: pemChain,
  );
}

/// Builds an Intel TDX quote (v4 or v5 with bodyType 2/3) with optional real
/// P-256 ECDSA quote signature, real `REPORTDATA[32..64]` nonce binding, and
/// optional `certDataType == 6` QE Report + PEM PCK cert chain.
Uint8List _buildSyntheticTdxQuote({
  int version = 4,
  int attestationKeyType = 2,
  int teeType = 0x81,
  int v5BodyType = 2,
  int tdAttributesFirstByte = 0x00,
  String? signingAddressHex,
  Uint8List? reportDataNonce32,
  bool signWithP256 = false,
  bool tamperQuoteBodyAfterSign = false,
  _TestPckChain? pckChain,
  String? overridePemPayload,
  int? overrideQeCertDataType,
  bool qeDebugMode = false,
  int qeIsvProdId = 1,
  int qeIsvSvn = 8,
  Uint8List? qeMrSigner32,
  bool tamperQeBinding = false,
  bool tamperQeReportSig = false,
  int certDataExtraBytes = 32,
  int trailingZeroBytes = 0,
  int? trailingNonZeroByte,
  bool corruptCertDataSize = false,
}) {
  const headerSize = 48;
  final v5DescriptorSize = version == 5 ? 6 : 0;
  final bodySize = version == 5 && v5BodyType == 3 ? 648 : 584;

  final attKey = _p256Key(9);
  final int certDataType;
  final Uint8List certData;

  if (pckChain != null) {
    certDataType = 6; // QE Report Certification Data
    final qeAuthData = Uint8List.fromList(utf8.encode('venice-qe-auth-data'));
    final qeReport = Uint8List(384);
    final qeView = ByteData.sublistView(qeReport);
    if (qeDebugMode) {
      qeReport[48] = 0x02; // SGX DEBUG bit
    }
    if (qeMrSigner32 != null) {
      qeReport.setRange(128, 160, qeMrSigner32);
    } else {
      qeReport.fillRange(128, 160, 0x99);
    }
    qeView.setUint16(256, qeIsvProdId, Endian.little);
    qeView.setUint16(258, qeIsvSvn, Endian.little);

    final bindingInput = Uint8List(attKey.rawXY.length + qeAuthData.length)
      ..setRange(0, attKey.rawXY.length, attKey.rawXY)
      ..setRange(
        attKey.rawXY.length,
        attKey.rawXY.length + qeAuthData.length,
        qeAuthData,
      );
    final bindingHash = VeniceE2eeCrypto.sha256Bytes(bindingInput);
    if (tamperQeBinding) {
      bindingHash[0] ^= 0xff;
    }
    qeReport.setRange(320, 352, bindingHash);

    final qeReportSig = _signEcdsaRaw(
      qeReport,
      pckChain.leafKey,
      digest: SHA256Digest(),
      blockLength: 64,
      coordBytes: 32,
    );
    if (tamperQeReportSig) {
      qeReportSig[0] ^= 0xff;
    }

    final pemBytes = Uint8List.fromList(
      utf8.encode(overridePemPayload ?? pckChain.pemChain),
    );
    final totalCertLen = 384 + 64 + 2 + qeAuthData.length + 2 + 4 + pemBytes.length;
    certData = Uint8List(totalCertLen);
    final certView = ByteData.sublistView(certData);
    certData.setRange(0, 384, qeReport);
    certData.setRange(384, 448, qeReportSig);
    certView.setUint16(448, qeAuthData.length, Endian.little);
    certData.setRange(450, 450 + qeAuthData.length, qeAuthData);
    final qeCertOffset = 450 + qeAuthData.length;
    certView.setUint16(
      qeCertOffset,
      overrideQeCertDataType ?? 5,
      Endian.little,
    ); // PEM PCK Cert Chain
    certView.setUint32(qeCertOffset + 2, pemBytes.length, Endian.little);
    certData.setRange(qeCertOffset + 6, qeCertOffset + 6 + pemBytes.length, pemBytes);
  } else {
    certDataType = 0;
    certData = Uint8List(certDataExtraBytes);
  }

  final sigLength = 134 + certData.length;
  final totalSize = headerSize +
      v5DescriptorSize +
      bodySize +
      4 +
      sigLength +
      trailingZeroBytes +
      (trailingNonZeroByte != null ? 1 : 0);

  final bytes = Uint8List(totalSize);
  final view = ByteData.sublistView(bytes);

  // Header
  view.setUint16(0, version, Endian.little);
  view.setUint16(2, attestationKeyType, Endian.little);
  view.setUint32(4, teeType, Endian.little);

  // V5 descriptor
  var bodyOffset = headerSize;
  if (version == 5) {
    view.setUint16(headerSize, v5BodyType, Endian.little);
    view.setUint32(headerSize + 2, bodySize, Endian.little);
    bodyOffset = headerSize + v5DescriptorSize;
  }

  // Deterministic measurements in body
  bytes.fillRange(bodyOffset + 0, bodyOffset + 16, 0x11); // teeTcbSvn
  bytes.fillRange(bodyOffset + 16, bodyOffset + 64, 0x22); // mrSeam
  bytes.fillRange(bodyOffset + 64, bodyOffset + 112, 0x33); // mrSignerSeam
  bytes[bodyOffset + 120] = tdAttributesFirstByte; // tdAttributes[0]
  bytes.fillRange(bodyOffset + 136, bodyOffset + 184, 0x44); // mrtd
  bytes.fillRange(bodyOffset + 328, bodyOffset + 376, 0x55); // rtmr0
  bytes.fillRange(bodyOffset + 376, bodyOffset + 424, 0x66); // rtmr1
  bytes.fillRange(bodyOffset + 424, bodyOffset + 472, 0x77); // rtmr2
  bytes.fillRange(bodyOffset + 472, bodyOffset + 520, 0x88); // rtmr3

  // Embed 20-byte signing address into REPORTDATA[0..20] (bodyOffset + 520)
  if (signingAddressHex != null) {
    final addrBytes = VeniceE2eeCrypto.parseHex(signingAddressHex)!;
    bytes.setRange(bodyOffset + 520, bodyOffset + 520 + addrBytes.length, addrBytes);
  }
  // Embed 32-byte nonce binding into REPORTDATA[32..64] (bodyOffset + 552)
  if (reportDataNonce32 != null) {
    bytes.setRange(bodyOffset + 552, bodyOffset + 584, reportDataNonce32);
  }

  // Signature block
  final sigLenOffset = bodyOffset + bodySize;
  view.setUint32(sigLenOffset, sigLength, Endian.little);
  final sigOffset = sigLenOffset + 4;

  if (signWithP256 || pckChain != null) {
    final signedRegion = Uint8List.fromList(bytes.sublist(0, sigLenOffset));
    final quoteSig = _signEcdsaRaw(
      signedRegion,
      attKey,
      digest: SHA256Digest(),
      blockLength: 64,
      coordBytes: 32,
    );
    bytes.setRange(sigOffset, sigOffset + 64, quoteSig);
    bytes.setRange(sigOffset + 64, sigOffset + 128, attKey.rawXY);
  }

  view.setUint16(sigOffset + 128, certDataType, Endian.little);
  final certSize = corruptCertDataSize ? certData.length + 4 : certData.length;
  view.setUint32(sigOffset + 130, certSize, Endian.little);
  bytes.setRange(sigOffset + 134, sigOffset + 134 + certData.length, certData);

  if (tamperQuoteBodyAfterSign) {
    bytes[bodyOffset + 136] ^= 0x01; // Flip one bit in MRTD after signing
  }

  if (trailingNonZeroByte != null) {
    bytes[totalSize - 1] = trailingNonZeroByte;
  }

  return bytes;
}

String _b64UrlNoPad(Uint8List bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

String _signEcJwt({
  required Map<String, dynamic> claims,
  required String alg,
  required String kid,
  required _TestEcKey key,
}) {
  final headerB64 = _b64UrlNoPad(
    Uint8List.fromList(
      utf8.encode(jsonEncode(<String, dynamic>{'alg': alg, 'typ': 'JWT', 'kid': kid})),
    ),
  );
  final payloadB64 = _b64UrlNoPad(
    Uint8List.fromList(utf8.encode(jsonEncode(claims))),
  );
  final signingInput = Uint8List.fromList(ascii.encode('$headerB64.$payloadB64'));
  final sigBytes = alg == 'ES384'
      ? _signEcdsaRaw(
          signingInput,
          key,
          digest: SHA384Digest(),
          blockLength: 128,
          coordBytes: 48,
        )
      : _signEcdsaRaw(
          signingInput,
          key,
          digest: SHA256Digest(),
          blockLength: 64,
          coordBytes: 32,
        );
  return '$headerB64.$payloadB64.${_b64UrlNoPad(sigBytes)}';
}

Map<String, dynamic> _ecJwk({
  required String kid,
  required String crv,
  required _TestEcKey key,
}) {
  final coordBytes = crv == 'P-384' ? 48 : 32;
  return <String, dynamic>{
    'kty': 'EC',
    'crv': crv,
    'kid': kid,
    'x': _b64UrlNoPad(Uint8List.fromList(key.rawXY.sublist(0, coordBytes))),
    'y': _b64UrlNoPad(Uint8List.fromList(key.rawXY.sublist(coordBytes))),
  };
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
    '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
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

typedef _MockHandler = ResponseBody Function(RequestOptions options);

class _MockDioAdapter implements HttpClientAdapter {
  final _MockHandler handler;
  final List<RequestOptions> requests = <RequestOptions>[];

  _MockDioAdapter(this.handler);

  @override
  Future<ResponseBody> fetch(
    RequestOptions options,
    Stream<Uint8List>? requestStream,
    Future<void>? cancelFuture,
  ) async {
    requests.add(options);
    return handler(options);
  }

  @override
  void close({bool force = false}) {}
}

ResponseBody _jsonResponse(Object? body, {int statusCode = 200}) {
  return ResponseBody.fromString(
    jsonEncode(body),
    statusCode,
    headers: const <String, List<String>>{
      Headers.contentTypeHeader: <String>[Headers.jsonContentType],
    },
  );
}

void main() {
  group('Intel TDX quote parsing & local P-256 / QE / PCK verification', () {
    test('parses valid v4 hex and base64 quotes identically and verifies P-256 signature',
        () {
      final kp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(kp.dispose);
      final addr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(kp.publicKeyHex)!;
      final nonceHex = VeniceE2eeCrypto.generateSecureNonceHex(32);

      final quoteBytes = _buildSyntheticTdxQuote(
        version: 4,
        signingAddressHex: addr,
        reportDataNonce32: VeniceE2eeCrypto.parseHex(nonceHex),
        signWithP256: true,
        trailingZeroBytes: 16,
      );
      final hexQuote = VeniceE2eeCrypto.bytesToHex(quoteBytes);
      final b64Quote = base64.encode(quoteBytes);

      final fromHex = VeniceTeeService.parseTdxQuote(hexQuote);
      final fromPrefixedHex = VeniceTeeService.parseTdxQuote('0x$hexQuote');
      final fromBase64 = VeniceTeeService.parseTdxQuote(b64Quote);

      expect(fromHex, isNotNull);
      expect(fromPrefixedHex, isNotNull);
      expect(fromBase64, isNotNull);

      expect(fromHex!.version, 4);
      expect(fromHex.teeType, 0x81);
      expect(fromHex.isDebugMode, isFalse);
      expect(fromHex.tdxQuoteSignatureVerified, isTrue);
      expect(fromHex.mrtd, '44' * 48);
      expect(fromHex.rtmr0, '55' * 48);
      expect(fromHex.rtmr3, '88' * 48);
      expect(fromHex.reportData.startsWith(addr), isTrue);

      expect(fromBase64!.reportData, equals(fromHex.reportData));
      expect(fromBase64.tdxQuoteSignatureVerified, isTrue);
      expect(fromPrefixedHex!.reportData, equals(fromHex.reportData));
    });

    test('parses and verifies P-256 signatures on valid v5 quotes (bodyType 2 and 3)',
        () {
      final kp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(kp.dispose);
      final addr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(kp.publicKeyHex)!;

      final v5Type2 = _buildSyntheticTdxQuote(
        version: 5,
        v5BodyType: 2,
        signingAddressHex: addr,
        signWithP256: true,
      );
      final v5Type3 = _buildSyntheticTdxQuote(
        version: 5,
        v5BodyType: 3,
        signingAddressHex: addr,
        signWithP256: true,
      );

      final parsed2 =
          VeniceTeeService.parseTdxQuote(VeniceE2eeCrypto.bytesToHex(v5Type2));
      final parsed3 =
          VeniceTeeService.parseTdxQuote(base64.encode(v5Type3));

      expect(parsed2, isNotNull);
      expect(parsed2!.version, 5);
      expect(parsed2.tdxQuoteSignatureVerified, isTrue);
      expect(parsed2.reportData.startsWith(addr), isTrue);

      expect(parsed3, isNotNull);
      expect(parsed3!.version, 5);
      expect(parsed3.tdxQuoteSignatureVerified, isTrue);
      expect(parsed3.reportData.startsWith(addr), isTrue);
    });

    test('detects tampered quote byte via local ECDSA P-256 verification', () {
      final tampered = _buildSyntheticTdxQuote(
        signWithP256: true,
        tamperQuoteBodyAfterSign: true,
      );
      final parsed = VeniceTeeService.parseTdxQuote(base64.encode(tampered));
      expect(parsed, isNotNull);
      expect(parsed!.hasQuoteSignature, isTrue);
      expect(parsed.tdxQuoteSignatureVerified, isFalse);
      expect(parsed.cryptoVerificationError, contains('ECDSA P-256'));
    });

    test('verifies full QE report binding and X.509 PCK cert chain against pinned root',
        () {
      final chain = _buildTestPckChain();
      final quoteBytes = _buildSyntheticTdxQuote(
        pckChain: chain,
      );
      final now = DateTime.utc(2026, 6, 1);

      // With synthetic root explicitly pinned -> full chain verified.
      final verified = VeniceTeeService.parseTdxQuote(
        base64.encode(quoteBytes),
        trustedRootFingerprints: <String>{chain.rootFingerprint},
        verificationTime: now,
      );
      expect(verified, isNotNull);
      expect(verified!.tdxQuoteSignatureVerified, isTrue);
      expect(verified.qeReportBindingVerified, isTrue);
      expect(verified.qeReportSignatureVerified, isTrue);
      expect(verified.pckCertChainVerified, isTrue);
      expect(verified.certChainSignatureInvalid, isFalse);
      expect(verified.rootCaFingerprint, chain.rootFingerprint);

      // With default Intel SGX Root CA pin -> synthetic root is unpinned
      // (pckCertChainVerified == false, NOT a tampered cert signature).
      final unpinned = VeniceTeeService.parseTdxQuote(
        base64.encode(quoteBytes),
        verificationTime: now,
      );
      expect(unpinned, isNotNull);
      expect(unpinned!.tdxQuoteSignatureVerified, isTrue);
      expect(unpinned.qeReportBindingVerified, isTrue);
      expect(unpinned.qeReportSignatureVerified, isTrue);
      expect(unpinned.pckCertChainVerified, isFalse);
      expect(unpinned.certChainSignatureInvalid, isFalse);
    });

    test('detects TD debug mode bit and rejects malformed TDX quotes', () {
      final debugQuote = _buildSyntheticTdxQuote(tdAttributesFirstByte: 0x01);
      final parsed = VeniceTeeService.parseTdxQuote(
        VeniceE2eeCrypto.bytesToHex(debugQuote),
      );
      expect(parsed, isNotNull);
      expect(parsed!.isDebugMode, isTrue);
      expect(VeniceTeeService.isTdDebugMode(parsed.tdAttributes), isTrue);
      expect(VeniceTeeService.isTdDebugMode('0000000000000000'), isFalse);
      expect(VeniceTeeService.isTdDebugMode('0200000000000000'), isFalse);
      expect(VeniceTeeService.isTdDebugMode('0300000000000000'), isTrue);
      expect(VeniceTeeService.isTdDebugMode('invalid'), isTrue);

      expect(
        VeniceTeeService.parseTdxQuote(
          VeniceE2eeCrypto.bytesToHex(_buildSyntheticTdxQuote(version: 3)),
        ),
        isNull,
      );
      expect(
        VeniceTeeService.parseTdxQuote(
          VeniceE2eeCrypto.bytesToHex(_buildSyntheticTdxQuote(teeType: 0x00)),
        ),
        isNull,
      );
      expect(
        VeniceTeeService.parseTdxQuote(
          VeniceE2eeCrypto.bytesToHex(
            _buildSyntheticTdxQuote(corruptCertDataSize: true),
          ),
        ),
        isNull,
      );
      expect(
        VeniceTeeService.parseTdxQuote(
          VeniceE2eeCrypto.bytesToHex(
            _buildSyntheticTdxQuote(trailingNonZeroByte: 0x01),
          ),
        ),
        isNull,
      );
      expect(VeniceTeeService.parseTdxQuote(''), isNull);
      expect(VeniceTeeService.parseTdxQuote('not-a-quote!!!'), isNull);
    });
  });

  group('E2EE Attestation Policy evaluation (H1)', () {
    late VeniceEphemeralKeyPair enclaveKp;
    late String enclaveAddress;
    late String clientNonceHex;
    late _TestPckChain validChain;
    final testNow = DateTime.utc(2026, 6, 1);

    setUp(() {
      enclaveKp = VeniceEphemeralKeyPair(
        privateKey: Uint8List(32)..[31] = 0x15,
        publicKeyHex: VeniceE2eeCrypto.bytesToHex(
          (ECCurve_secp256k1().G * BigInt.from(0x15))!.getEncoded(false),
        ),
      );
      enclaveAddress =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp.publicKeyHex)!;
      clientNonceHex = VeniceE2eeCrypto.generateSecureNonceHex(32);
      validChain = _buildTestPckChain();
    });

    tearDown(() {
      enclaveKp.dispose();
    });

    VeniceAttestationResult buildAttestation({
      bool serverVerified = true,
      String? nonce,
      String? clientNonce,
      String attestedModel = 'e2ee-qwen3-6-35b-a3b',
      String? signingKey,
      String? signingAddress,
      String? intelQuote,
      bool useFullChain = true,
      NvidiaPayload? nvidiaPayload,
      bool nvidiaPayloadInvalid = false,
      ServerVerification? serverVerification,
      bool omitServerVerification = false,
      Set<String>? trustedRoots,
    }) {
      final effectiveClientNonce = clientNonce ?? clientNonceHex;
      final quote = intelQuote ??
          VeniceE2eeCrypto.bytesToHex(
            _buildSyntheticTdxQuote(
              signingAddressHex: enclaveAddress,
              reportDataNonce32: VeniceE2eeCrypto.parseHex(effectiveClientNonce),
              signWithP256: true,
              pckChain: useFullChain ? validChain : null,
            ),
          );
      return VeniceAttestationResult(
        serverVerified: serverVerified,
        nonce: nonce ?? effectiveClientNonce,
        clientNonce: effectiveClientNonce,
        attestedModel: attestedModel,
        teeProvider: 'intel-tdx',
        signingKey: signingKey ?? enclaveKp.publicKeyHex,
        signingAddress: signingAddress ?? '0x$enclaveAddress',
        intelQuote: quote,
        parsedTdxQuote: VeniceTeeService.parseTdxQuote(
          quote,
          trustedRootFingerprints:
              trustedRoots ?? (useFullChain ? <String>{validChain.rootFingerprint} : null),
          verificationTime: testNow,
        ),
        nvidiaPayload: nvidiaPayload,
        nvidiaPayloadInvalid: nvidiaPayloadInvalid,
        serverVerification: omitServerVerification
            ? null
            : (serverVerification ??
                const ServerVerification(
                  tdxValid: true,
                  nvidiaValid: true,
                  nonceBound: true,
                  signingAddressBound: true,
                  verifiedAt: '2026-12-04T08:00:00Z',
                )),
        fetchedAt: testNow,
      );
    }

    test('R1: strict policy REJECTS unsigned and unchained quotes (fails closed)',
        () {
      // 1. Unsigned (all-zero signature) quote with valid REPORTDATA -> MUST FAIL
      final unsignedQuote = VeniceE2eeCrypto.bytesToHex(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          signWithP256: false,
        ),
      );
      final unsignedEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: unsignedQuote, useFullChain: false),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(unsignedEval.passed, isFalse);
      expect(unsignedEval.trustLevel, VeniceAttestationTrustLevel.failed);
      expect(unsignedEval.tdxQuoteSignatureVerified, isFalse);

      // 2. Signed but unchained (certDataType == 0) quote -> MUST FAIL in default strict mode
      final unchainedEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(useFullChain: false),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(unchainedEval.passed, isFalse);
      expect(unchainedEval.trustLevel, VeniceAttestationTrustLevel.failed);
      expect(unchainedEval.pckCertChainVerified, isFalse);
      expect(
        unchainedEval.failures.join(' '),
        contains('certification data type 0'),
      );

      // 3. Explicit non-strict opt-out still records locallyBoundUnchained
      final nonStrictEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(useFullChain: false),
        'e2ee-qwen3-6-35b-a3b',
        requireVerifiedChain: false,
        verificationTime: testNow,
      );
      expect(nonStrictEval.passed, isTrue);
      expect(
        nonStrictEval.trustLevel,
        VeniceAttestationTrustLevel.locallyBoundUnchained,
      );
    });

    test('R1: passes locally with full verified chain and raw/SHA-256 nonce bindings',
        () {
      final rawEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(rawEval.passed, isTrue);
      expect(rawEval.failures, isEmpty);
      expect(rawEval.keyBoundLocally, isTrue);
      expect(rawEval.nonceBoundLocally, isTrue);
      expect(rawEval.nonceBindingMethod, 'raw');
      expect(rawEval.tdxQuoteSignatureVerified, isTrue);
      expect(rawEval.qeReportBindingVerified, isTrue);
      expect(rawEval.pckCertChainVerified, isTrue);
      expect(rawEval.trustLevel, VeniceAttestationTrustLevel.locallyVerifiedChain);

      final shaOfBytes = VeniceE2eeCrypto.sha256Bytes(
        VeniceE2eeCrypto.parseHex(clientNonceHex)!,
      );
      final quoteShaBytes = VeniceE2eeCrypto.bytesToHex(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: shaOfBytes,
          pckChain: validChain,
        ),
      );
      final evalBytes = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: quoteShaBytes),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(evalBytes.passed, isTrue);
      expect(evalBytes.nonceBoundLocally, isTrue);
      expect(evalBytes.nonceBindingMethod, 'sha256');

      final shaOfUtf8 = VeniceE2eeCrypto.sha256Bytes(
        Uint8List.fromList(utf8.encode(clientNonceHex)),
      );
      final quoteShaUtf8 = VeniceE2eeCrypto.bytesToHex(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: shaOfUtf8,
          pckChain: validChain,
        ),
      );
      final evalUtf8 = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: quoteShaUtf8),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(evalUtf8.passed, isTrue);
      expect(evalUtf8.nonceBoundLocally, isTrue);
      expect(evalUtf8.nonceBindingMethod, 'sha256');
    });

    test('REJECTS mismatched REPORTDATA[32..64] even if server_verification claims nonceBound=true and verified=true',
        () {
      final wrongNonceQuote = VeniceE2eeCrypto.bytesToHex(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: Uint8List(32)..fillRange(0, 32, 0xaa),
          pckChain: validChain,
        ),
      );
      final eval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(
          serverVerified: true,
          intelQuote: wrongNonceQuote,
          serverVerification: const ServerVerification(
            tdxValid: true,
            nvidiaValid: true,
            nonceBound: true,
            signingAddressBound: true,
          ),
        ),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(eval.passed, isFalse);
      expect(eval.nonceBoundLocally, isFalse);
      expect(eval.nonceBindingMethod, 'none');
      expect(eval.trustLevel, VeniceAttestationTrustLevel.failed);
      expect(eval.failures.join(' '), contains('REPORTDATA[32..64]'));
    });

    test('treats server_verification as informational only (passes local full-chain checks even if server_verification is omitted)',
        () {
      final eval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(
          serverVerified: false,
          omitServerVerification: true,
        ),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(eval.passed, isTrue);
      expect(eval.nonceBoundLocally, isTrue);
      expect(eval.keyBoundLocally, isTrue);
      expect(eval.trustLevel, VeniceAttestationTrustLevel.locallyVerifiedChain);
    });

    test('R1: unpinned root, expired cert, corrupt PEM/X.509, and bad basicConstraints/keyUsage all FAIL CLOSED',
        () {
      // 1. Unpinned root fails closed in strict mode
      final quote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: validChain,
        ),
      );
      final unpinnedEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: quote),
        'e2ee-qwen3-6-35b-a3b',
        verificationTime: testNow,
      );
      expect(unpinnedEval.passed, isFalse);
      expect(unpinnedEval.pckCertChainVerified, isFalse);
      expect(unpinnedEval.trustLevel, VeniceAttestationTrustLevel.failed);

      // 2. Expired certificate chain fails closed
      final expiredEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: quote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: DateTime.utc(2035, 1, 1),
      );
      expect(expiredEval.passed, isFalse);
      expect(expiredEval.pckCertChainVerified, isFalse);

      // 3. Non-PEM / corrupt PEM fails closed even when requireVerifiedChain=false
      final badPemQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: validChain,
          overridePemPayload: 'not-valid-pem-at-all',
        ),
      );
      final badPemEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: badPemQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        requireVerifiedChain: false,
        verificationTime: testNow,
      );
      expect(badPemEval.passed, isFalse);

      // 4. Corrupt DER inside PEM fails closed
      final badDerQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: validChain,
          overridePemPayload:
              '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n',
        ),
      );
      final badDerEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: badDerQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(badDerEval.passed, isFalse);

      // 5. Intermediate CA missing basicConstraints CA=true -> FAIL (finding B4)
      final noCaInterChain = _buildTestPckChain(interIsCa: false);
      final noCaQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: noCaInterChain,
        ),
      );
      final noCaEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: noCaQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{noCaInterChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(noCaEval.passed, isFalse);
      expect(noCaEval.failures.join(' '), contains('basicConstraints'));

      // 6. Intermediate CA missing keyCertSign keyUsage -> FAIL (finding B4)
      final noCertSignChain = _buildTestPckChain(interKeyUsageByte0: 0x80);
      final noCertSignQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: noCertSignChain,
        ),
      );
      final noCertSignEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: noCertSignQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{noCertSignChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(noCertSignEval.passed, isFalse);
      expect(noCertSignEval.failures.join(' '), contains('keyCertSign'));

      // 7. Root CA pathLenConstraint=0 violated by intermediate CA -> FAIL
      final pathLenChain = _buildTestPckChain(rootPathLenConstraint: 0);
      final pathLenQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: pathLenChain,
        ),
      );
      final pathLenEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: pathLenQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{pathLenChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(pathLenEval.passed, isFalse);
      expect(pathLenEval.failures.join(' '), contains('pathLenConstraint'));

      // 8. Leaf cert with CA=true -> FAIL
      final caLeafChain = _buildTestPckChain(leafIsCa: true);
      final caLeafQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: caLeafChain,
        ),
      );
      final caLeafEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: caLeafQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{caLeafChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(caLeafEval.passed, isFalse);
      expect(caLeafEval.failures.join(' '), contains('CA=true'));

      // 9. Leaf cert without digitalSignature keyUsage -> FAIL
      final noDigSigChain = _buildTestPckChain(leafKeyUsageByte0: 0x20);
      final noDigSigQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: noDigSigChain,
        ),
      );
      final noDigSigEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: noDigSigQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{noDigSigChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(noDigSigEval.passed, isFalse);
      expect(noDigSigEval.failures.join(' '), contains('digitalSignature'));

      // 10. Quoting Enclave with SGX DEBUG bit set -> FAIL
      final qeDebugQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: validChain,
          qeDebugMode: true,
        ),
      );
      final qeDebugEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: qeDebugQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
      );
      expect(qeDebugEval.passed, isFalse);
      expect(qeDebugEval.failures.join(' '), contains('SGX DEBUG'));
    });

    test('R2: MRTD/RTMR allowlist pinning, QE identity, TCB SVN, and local revocation policy',
        () {
      final att = buildAttestation();

      // 1. Matching MRTD + RTMR0 allowlist -> passes with measurementsPinnedAndVerified=true
      final matchPolicy = VeniceAttestationPinPolicy(
        measurementPins: <VeniceEnclaveMeasurementPin>[
          VeniceEnclaveMeasurementPin(
            modelId: 'e2ee-qwen3-6-35b-a3b',
            allowedMrtd: <String>{'44' * 48},
            allowedRtmr0: <String>{'55' * 48},
          ),
        ],
        allowedQeMrSigners: <String>{'99' * 32},
        expectedQeIsvProdId: 1,
        minQeIsvSvn: 8,
        minTeeTcbSvn: Uint8List(16)..fillRange(0, 16, 0x11),
      );
      final matchEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        att,
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: matchPolicy,
      );
      expect(matchEval.passed, isTrue);
      expect(matchEval.measurementsPinnedAndVerified, isTrue);
      expect(matchEval.qeIdentityVerified, isTrue);
      expect(matchEval.tcbPolicyVerified, isTrue);

      // 2. Mismatched MRTD -> fails closed
      final badMrtdEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        att,
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: VeniceAttestationPinPolicy(
          measurementPins: <VeniceEnclaveMeasurementPin>[
            VeniceEnclaveMeasurementPin(
              modelId: 'e2ee-qwen3-6-35b-a3b',
              allowedMrtd: <String>{'ff' * 48},
            ),
          ],
        ),
      );
      expect(badMrtdEval.passed, isFalse);
      expect(badMrtdEval.measurementsPinnedAndVerified, isFalse);

      // 2b. T-5: pins without MRTD (TDX-module or RTMR-only) never count as
      // pinning the workload, even when they match the quote.
      for (final pin in <VeniceEnclaveMeasurementPin>[
        VeniceEnclaveMeasurementPin(
          modelId: 'e2ee-qwen3-6-35b-a3b',
          allowedMrSeam: <String>{'22' * 48},
        ),
        VeniceEnclaveMeasurementPin(
          modelId: 'e2ee-qwen3-6-35b-a3b',
          allowedRtmr0: <String>{'55' * 48},
        ),
      ]) {
        expect(pin.hasAnyMeasurement, isFalse);
        final eval = VeniceTeeService.evaluateE2eeAttestationPolicy(
          att,
          'e2ee-qwen3-6-35b-a3b',
          trustedRootFingerprints: <String>{validChain.rootFingerprint},
          verificationTime: testNow,
          pinPolicy: VeniceAttestationPinPolicy(
            measurementPins: <VeniceEnclaveMeasurementPin>[pin],
          ),
        );
        expect(eval.measurementsPinnedAndVerified, isFalse);
      }

      // 3. requireMeasurementPin=true with empty pins -> fails closed
      final reqPinEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        att,
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: const VeniceAttestationPinPolicy(
          requireMeasurementPin: true,
        ),
      );
      expect(reqPinEval.passed, isFalse);

      // 4. QE ISVSVN downgrade -> fails closed
      final lowSvnEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        att,
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: const VeniceAttestationPinPolicy(minQeIsvSvn: 9),
      );
      expect(lowSvnEval.passed, isFalse);

      // 5. TDX TEE TCB SVN below minimum -> fails closed
      final lowTcbEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        att,
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: VeniceAttestationPinPolicy(
          minTeeTcbSvn: Uint8List(16)..fillRange(0, 16, 0x12),
        ),
      );
      expect(lowTcbEval.passed, isFalse);

      // 6. Revoked leaf cert fingerprint -> fails closed
      final leafFp = VeniceE2eeCrypto.bytesToHex(
        VeniceE2eeCrypto.sha256Bytes(validChain.leafDer),
      );
      final revokedEval = VeniceTeeService.evaluateE2eeAttestationPolicy(
        att,
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{validChain.rootFingerprint},
        verificationTime: testNow,
        pinPolicy: VeniceAttestationPinPolicy(
          revokedCertFingerprints: <String>{leafFp},
        ),
      );
      expect(revokedEval.passed, isFalse);
      expect(revokedEval.failures.join(' '), contains('revoked'));
    });

    test('hard-fails on invalid quote ECDSA, invalid QE binding, invalid QE sig, or invalid X.509 cert sig',
        () {
      final now = DateTime.utc(2026, 6, 1);

      // 1. Tampered quote body after P-256 signing
      final badQuoteSig = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          signWithP256: true,
          tamperQuoteBodyAfterSign: true,
        ),
      );
      final evalBadQuote = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: badQuoteSig),
        'e2ee-qwen3-6-35b-a3b',
        verificationTime: now,
      );
      expect(evalBadQuote.passed, isFalse);
      expect(evalBadQuote.trustLevel, VeniceAttestationTrustLevel.failed);

      // 2. Bad QE report binding hash
      final chain = _buildTestPckChain();
      final badQeBinding = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: chain,
          tamperQeBinding: true,
        ),
      );
      final evalBadBinding = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: badQeBinding),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{chain.rootFingerprint},
        verificationTime: now,
      );
      expect(evalBadBinding.passed, isFalse);
      expect(evalBadBinding.trustLevel, VeniceAttestationTrustLevel.failed);

      // 3. Bad QE report signature
      final badQeSig = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: chain,
          tamperQeReportSig: true,
        ),
      );
      final evalBadQeSig = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: badQeSig),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{chain.rootFingerprint},
        verificationTime: now,
      );
      expect(evalBadQeSig.passed, isFalse);
      expect(evalBadQeSig.trustLevel, VeniceAttestationTrustLevel.failed);

      // 4. Tampered X.509 leaf certificate signature in PCK chain
      final badCertChain = _buildTestPckChain(tamperLeafCertSig: true);
      final badChainQuote = base64.encode(
        _buildSyntheticTdxQuote(
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          pckChain: badCertChain,
        ),
      );
      final evalBadCert = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: badChainQuote),
        'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{badCertChain.rootFingerprint},
        verificationTime: now,
      );
      expect(evalBadCert.passed, isFalse);
      expect(evalBadCert.trustLevel, VeniceAttestationTrustLevel.failed);
    });

    test('rejects debug-mode quote, echoed nonce mismatch, model mismatch, and signing-key binding mismatch',
        () {
      final debugQuoteHex = VeniceE2eeCrypto.bytesToHex(
        _buildSyntheticTdxQuote(
          tdAttributesFirstByte: 0x01,
          signingAddressHex: enclaveAddress,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          signWithP256: true,
        ),
      );
      expect(
        VeniceTeeService.evaluateE2eeAttestationPolicy(
          buildAttestation(intelQuote: debugQuoteHex),
          'e2ee-qwen3-6-35b-a3b',
        ).passed,
        isFalse,
      );

      expect(
        VeniceTeeService.evaluateE2eeAttestationPolicy(
          buildAttestation(nonce: '00' * 32, clientNonce: clientNonceHex),
          'e2ee-qwen3-6-35b-a3b',
        ).passed,
        isFalse,
      );

      expect(
        VeniceTeeService.evaluateE2eeAttestationPolicy(
          buildAttestation(attestedModel: 'other-model'),
          'e2ee-qwen3-6-35b-a3b',
        ).passed,
        isFalse,
      );

      final otherKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(otherKp.dispose);
      final otherAddr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(otherKp.publicKeyHex)!;
      final wrongKeyQuote = VeniceE2eeCrypto.bytesToHex(
        _buildSyntheticTdxQuote(
          signingAddressHex: otherAddr,
          reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonceHex),
          signWithP256: true,
        ),
      );
      final evalWrongKey = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(intelQuote: wrongKeyQuote),
        'e2ee-qwen3-6-35b-a3b',
      );
      expect(evalWrongKey.passed, isFalse);
      expect(evalWrongKey.keyBoundLocally, isFalse);

      final evalAddr = VeniceTeeService.evaluateE2eeAttestationPolicy(
        buildAttestation(signingAddress: '0x${'00' * 20}'),
        'e2ee-qwen3-6-35b-a3b',
      );
      expect(evalAddr.passed, isFalse);
    });
  });

  group('Mock Dio API integration tests (Attestation, Signature, NRAS JWKS)', () {
    test('fetchModelCapabilities parses /models JSON and sends Bearer token',
        () async {
      final adapter = _MockDioAdapter((options) {
        expect(options.uri.toString(), 'https://api.venice.ai/api/v1/models');
        expect(options.headers['Authorization'], 'Bearer test-key');
        return _jsonResponse(<String, dynamic>{
          'object': 'list',
          'data': <Map<String, dynamic>>[
            <String, dynamic>{
              'id': 'e2ee-qwen3-6-35b-a3b',
              'model_spec': <String, dynamic>{
                'availableContextTokens': 131072,
                'privacy': 'private',
                'capabilities': <String, dynamic>{
                  'supportsE2EE': true,
                  'supportsTeeAttestation': true,
                  'supportsReasoning': true,
                  'supportsFunctionCalling': true,
                  'supportsVision': false,
                },
              },
            },
            <String, dynamic>{
              'id': 'tee-llama-3-3-70b',
              'model_spec': <String, dynamic>{
                'availableContextTokens': 65536,
                'privacy': 'private',
                'capabilities': <String, dynamic>{
                  'supportsE2EE': false,
                  'supportsTeeAttestation': true,
                  'supportsVision': true,
                },
              },
            },
          ],
        });
      });

      final dio = Dio()..httpClientAdapter = adapter;
      final models = await VeniceTeeService.fetchModelCapabilities(
        dio,
        apiUrl: 'https://api.venice.ai/api/v1/',
        apiKey: 'test-key',
      );

      expect(models.length, 2);
      expect(models[0].supportsE2EE, isTrue);
      expect(models[1].supportsE2EE, isFalse);
      expect(models[1].supportsTeeAttestation, isTrue);
    });

    test('fetchAndVerifyAttestation verifies local nonce binding and full chain',
        () async {
      final enclaveKp = VeniceEphemeralKeyPair(
        privateKey: Uint8List(32)..[31] = 7,
        publicKeyHex: VeniceE2eeCrypto.bytesToHex(
          (ECCurve_secp256k1().G * BigInt.from(7))!.getEncoded(false),
        ),
      );
      addTearDown(enclaveKp.dispose);
      final enclaveAddr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(enclaveKp.publicKeyHex)!;
      final chain = _buildTestPckChain();

      final adapter = _MockDioAdapter((options) {
        expect(options.uri.path, '/api/v1/tee/attestation');
        expect(options.queryParameters['model'], 'e2ee-qwen3-6-35b-a3b');
        final clientNonce = options.queryParameters['nonce'] as String;
        expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(clientNonce), isTrue);

        final quoteB64 = base64.encode(
          _buildSyntheticTdxQuote(
            signingAddressHex: enclaveAddr,
            reportDataNonce32: VeniceE2eeCrypto.parseHex(clientNonce),
            pckChain: chain,
          ),
        );

        return _jsonResponse(<String, dynamic>{
          'verified': true,
          'nonce': clientNonce,
          'model': 'e2ee-qwen3-6-35b-a3b',
          'tee_provider': 'phala-tdx',
          'signing_key': enclaveKp.publicKeyHex,
          'signing_address': '0x$enclaveAddr',
          'intel_quote': quoteB64,
          'nvidia_payload': jsonEncode(<String, dynamic>{
            'nonce': clientNonce,
            'arch': 'HOPPER',
            'evidence_list': <Map<String, dynamic>>[
              <String, dynamic>{
                'certificate': 'cert-pem',
                'evidence': 'spdm-evidence',
                'arch': 'HOPPER',
              },
            ],
          }),
        });
      });

      final dio = Dio()..httpClientAdapter = adapter;
      final attestation = await VeniceTeeService.fetchAndVerifyAttestation(
        dio,
        apiUrl: 'https://api.venice.ai/api/v1',
        apiKey: 'test-key',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        trustedRootFingerprints: <String>{chain.rootFingerprint},
        verificationTime: DateTime.utc(2026, 6, 1),
      );

      expect(attestation.policyPassed, isTrue);
      expect(attestation.nonceBoundLocally, isTrue);
      expect(attestation.nonceBindingMethod, 'raw');
      expect(attestation.keyBoundLocally, isTrue);
      expect(attestation.tdxQuoteSignatureVerified, isTrue);
      expect(attestation.qeReportBindingVerified, isTrue);
      expect(attestation.pckCertChainVerified, isTrue);
      expect(
        attestation.trustLevel,
        VeniceAttestationTrustLevel.locallyVerifiedChain,
      );
    });

    test('verifyCompletionSignature binds to attested address and separates failed vs error',
        () async {
      final signerKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      final rogueKp = VeniceE2eeCrypto.generateEphemeralKeyPair();
      addTearDown(() {
        signerKp.dispose();
        rogueKp.dispose();
      });
      final signerAddr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(signerKp.publicKeyHex)!;
      final rogueAddr =
          VeniceE2eeCrypto.deriveSigningAddressFromKey(rogueKp.publicKeyHex)!;
      const content = 'Enclave-signed completion text.';
      final validSig = _signEip191(content, signerKp.privateKey);
      final rogueSig = _signEip191(content, rogueKp.privateKey);

      var mode = 'valid';
      final adapter = _MockDioAdapter((options) {
        if (mode == '404') {
          return _jsonResponse(<String, dynamic>{'error': 'not found'},
              statusCode: 404);
        }
        if (mode == 'rogue') {
          return _jsonResponse(<String, dynamic>{
            'text': content,
            'signature': rogueSig,
            'signing_address': '0x$rogueAddr',
          });
        }
        return _jsonResponse(<String, dynamic>{
          'text': content,
          'signature': <String, dynamic>{'value': '0x$validSig'},
          'signing_address': '0x$signerAddr',
        });
      });

      final dio = Dio()..httpClientAdapter = adapter;

      final ok = await VeniceTeeService.verifyCompletionSignature(
        dio,
        apiUrl: 'https://api.venice.ai/api/v1',
        apiKey: 'test-key',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        requestId: 'chatcmpl-789',
        expectedSigningAddress: signerAddr,
        expectedContent: content,
      );
      expect(ok.verified, isTrue);
      expect(ok.status, VeniceSignatureStatus.verified);

      // Rogue signer -> cryptographic failure (NOT verified, status == failed)
      mode = 'rogue';
      final rogue = await VeniceTeeService.verifyCompletionSignature(
        dio,
        apiUrl: 'https://api.venice.ai/api/v1',
        apiKey: 'test-key',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        requestId: 'chatcmpl-789',
        expectedSigningAddress: signerAddr,
        expectedContent: content,
      );
      expect(rogue.verified, isFalse);
      expect(rogue.status, VeniceSignatureStatus.failed);

      // Transient HTTP 404 -> status == error (NOT verified!)
      mode = '404';
      final transient = await VeniceTeeService.verifyCompletionSignature(
        dio,
        apiUrl: 'https://api.venice.ai/api/v1',
        apiKey: 'test-key',
        modelId: 'e2ee-qwen3-6-35b-a3b',
        requestId: 'chatcmpl-789',
        expectedSigningAddress: signerAddr,
        expectedContent: content,
      );
      expect(transient.verified, isFalse);
      expect(transient.status, VeniceSignatureStatus.error);
    });

    test(
      'verifyCompletionSignatureByHashes accepts Venice proxy-rewritten Phala and NEAR AI signatures while rejecting mismatched request/model/receipt',
      () async {
        VeniceTeeService.resetProxySignatureReplayGuardForTesting();
        final enclaveKey = VeniceE2eeCrypto.generateEphemeralKeyPair();
        final rogueKey = VeniceE2eeCrypto.generateEphemeralKeyPair();
        final enclaveAddr = VeniceE2eeCrypto.deriveSigningAddressFromKey(
          enclaveKey.publicKeyHex,
        )!;
        final proxyReqHash = VeniceE2eeCrypto.sha256Hex('proxied-upstream-req');
        final proxyRespHash = VeniceE2eeCrypto.sha256Hex('proxied-upstream-resp');
        final clientReqHash = VeniceE2eeCrypto.sha256Hex('client-sent-req');
        final clientRespHash = VeniceE2eeCrypto.sha256Hex('client-decrypted-resp');

        late Map<String, dynamic> responsePayload;
        final dio = Dio()
          ..httpClientAdapter = _MockDioAdapter((options) {
            return _jsonResponse(responsePayload);
          });

        // 1. Phala aci/1 proxy response: <reqHash>:<respHash> + receipt.event_log
        final phalaText = '$proxyReqHash:$proxyRespHash';
        responsePayload = <String, dynamic>{
          'api_version': 'aci/1',
          'text': phalaText,
          'signature': _signEip191(phalaText, enclaveKey.privateKey),
          'signing_address': '0x$enclaveAddr',
          'model': 'e2ee-qwen-2-5-7b-p',
          'requested_request_id': 'req_phala_1',
          'tee_provider': 'phala',
          'upstream_model': 'qwen/qwen-2.5-7b-instruct',
          'receipt': {
            'chat_id': 'req_phala_1',
            'event_log': [
              {'type': 'request.received', 'body_hash': 'sha256:$proxyReqHash'},
              {'type': 'response.returned', 'body_hash': 'sha256:$proxyRespHash'},
            ],
          },
        };
        final phalaOk = await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-qwen-2-5-7b-p',
          requestId: 'req_phala_1',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
        );
        expect(phalaOk.verified, isTrue);
        expect(phalaOk.hashesVerifiedLocally, isFalse);

        // Replaying the same signed text with the SAME requestId on a fresh
        // completion (allowSameRequestReverify == false) -> FAIL (F-1).
        final sameIdReplay =
            await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-qwen-2-5-7b-p',
          requestId: 'req_phala_1',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
        );
        expect(sameIdReplay.verified, isFalse);
        expect(sameIdReplay.status, VeniceSignatureStatus.failed);
        expect(sameIdReplay.error, contains('replay'));

        // Explicit manual re-verification of the same request is fine.
        final phalaAgain =
            await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-qwen-2-5-7b-p',
          requestId: 'req_phala_1',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
          allowSameRequestReverify: true,
        );
        expect(phalaAgain.verified, isTrue);

        // Replaying the same enclave-signed text for another request -> FAIL
        // even if allowSameRequestReverify is true.
        final replayPayload = Map<String, dynamic>.of(responsePayload)
          ..['requested_request_id'] = 'req_phala_2'
          ..['receipt'] = <String, dynamic>{
            ...(responsePayload['receipt'] as Map<String, dynamic>),
            'chat_id': 'req_phala_2',
          };
        responsePayload = replayPayload;
        final replayed =
            await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-qwen-2-5-7b-p',
          requestId: 'req_phala_2',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
          allowSameRequestReverify: true,
        );
        expect(replayed.verified, isFalse);
        expect(replayed.status, VeniceSignatureStatus.failed);
        expect(replayed.error, contains('replay'));

        // 2. NEAR AI proxy response: <upstream_model>:<reqHash>:<respHash>
        final nearText = 'z-ai/glm-5.3-flash:$proxyReqHash:$proxyRespHash';
        responsePayload = <String, dynamic>{
          'text': nearText,
          'signature': _signEip191(nearText, enclaveKey.privateKey),
          'signing_address': '0x$enclaveAddr',
          'model': 'e2ee-glm-5-3-flash',
          'requested_request_id': 'chatcmpl-near-1',
          'tee_provider': 'near-ai',
          'upstream_model': 'z-ai/glm-5.3-flash',
        };
        final nearOk = await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-glm-5-3-flash',
          requestId: 'chatcmpl-near-1',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
          expectedCombinedReasoningContentHash:
              VeniceE2eeCrypto.sha256Hex('reason+content'),
        );
        expect(nearOk.verified, isTrue);
        expect(nearOk.hashesVerifiedLocally, isFalse);
        expect(nearOk.reasoningCoveredBySignature, isFalse);

        // 3. Mismatched requested_request_id -> MUST FAIL
        responsePayload['requested_request_id'] = 'chatcmpl-other';
        final wrongReqId =
            await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-glm-5-3-flash',
          requestId: 'chatcmpl-near-1',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
        );
        expect(wrongReqId.verified, isFalse);
        expect(wrongReqId.status, VeniceSignatureStatus.failed);

        // 4. Mismatched upstream_model prefix in signed text -> MUST FAIL
        final badPrefixText = 'wrong/model:$proxyReqHash:$proxyRespHash';
        responsePayload = <String, dynamic>{
          'text': badPrefixText,
          'signature': _signEip191(badPrefixText, enclaveKey.privateKey),
          'signing_address': '0x$enclaveAddr',
          'model': 'e2ee-glm-5-3-flash',
          'requested_request_id': 'chatcmpl-near-1',
          'tee_provider': 'near-ai',
          'upstream_model': 'z-ai/glm-5.3-flash',
        };
        final wrongPrefix =
            await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-glm-5-3-flash',
          requestId: 'chatcmpl-near-1',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
        );
        expect(wrongPrefix.verified, isFalse);
        expect(wrongPrefix.status, VeniceSignatureStatus.failed);

        // 5. Tampered Phala receipt.event_log hash -> MUST FAIL
        responsePayload = <String, dynamic>{
          'api_version': 'aci/1',
          'text': phalaText,
          'signature': _signEip191(phalaText, enclaveKey.privateKey),
          'signing_address': '0x$enclaveAddr',
          'model': 'e2ee-qwen-2-5-7b-p',
          'requested_request_id': 'req_phala_1',
          'tee_provider': 'phala',
          'upstream_model': 'qwen/qwen-2.5-7b-instruct',
          'receipt': {
            'chat_id': 'req_phala_1',
            'event_log': [
              {'type': 'request.received', 'body_hash': 'sha256:${'0' * 64}'},
              {'type': 'response.returned', 'body_hash': 'sha256:$proxyRespHash'},
            ],
          },
        };
        final badReceipt =
            await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-qwen-2-5-7b-p',
          requestId: 'req_phala_1',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
        );
        expect(badReceipt.verified, isFalse);

        // 6. Rogue signer even with valid proxy metadata -> MUST FAIL
        responsePayload['signature'] =
            _signEip191(phalaText, rogueKey.privateKey);
        responsePayload['receipt'] = {
          'chat_id': 'req_phala_1',
          'event_log': [
            {'type': 'request.received', 'body_hash': 'sha256:$proxyReqHash'},
            {'type': 'response.returned', 'body_hash': 'sha256:$proxyRespHash'},
          ],
        };
        final rogue = await VeniceTeeService.verifyCompletionSignatureByHashes(
          dio,
          apiUrl: 'https://api.venice.ai/api/v1',
          apiKey: 'test-key',
          modelId: 'e2ee-qwen-2-5-7b-p',
          requestId: 'req_phala_1',
          expectedSigningAddress: enclaveAddr,
          expectedRequestHash: clientReqHash,
          expectedContentHash: clientRespHash,
        );
        expect(rogue.verified, isFalse);
        expect(rogue.status, VeniceSignatureStatus.failed);

        enclaveKey.dispose();
        rogueKey.dispose();
      },
    );

    test('verifyNvidiaNras verifies ES384, ES256, and RS256 JWTs against JWKS and enforces clientNonce',
        () async {
      final clientNonce = VeniceE2eeCrypto.generateSecureNonceHex(32);
      final payload = NvidiaPayload(
        nonce: clientNonce,
        arch: 'HOPPER',
        evidenceList: const <NvidiaEvidence>[
          NvidiaEvidence(
            certificate: 'cert',
            evidence: 'evid',
            arch: 'HOPPER',
          ),
        ],
      );

      final es384Key = _p384Key(4);
      final es256Key = _p256Key(5);

      // Generate a real 2048-bit RSA key for RS256 verification test.
      final fortuna = FortunaRandom()
        ..seed(KeyParameter(Uint8List.fromList(List<int>.generate(32, (i) => i + 7))));
      final rsaGen = RSAKeyGenerator()
        ..init(
          ParametersWithRandom(
            RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 12),
            fortuna,
          ),
        );
      final rsaPair = rsaGen.generateKeyPair();
      final rsaPub = rsaPair.publicKey;
      final rsaPriv = rsaPair.privateKey;

      String signRs256Jwt(Map<String, dynamic> claims, String kid) {
        final headerB64 = _b64UrlNoPad(
          Uint8List.fromList(
            utf8.encode(
              jsonEncode(<String, dynamic>{'alg': 'RS256', 'typ': 'JWT', 'kid': kid}),
            ),
          ),
        );
        final payloadB64 = _b64UrlNoPad(
          Uint8List.fromList(utf8.encode(jsonEncode(claims))),
        );
        final input = Uint8List.fromList(ascii.encode('$headerB64.$payloadB64'));
        final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
          ..init(true, PrivateKeyParameter<RSAPrivateKey>(rsaPriv));
        final sig = signer.generateSignature(input);
        return '$headerB64.$payloadB64.${_b64UrlNoPad(sig.bytes)}';
      }

      final jwksBody = <String, dynamic>{
        'keys': <Map<String, dynamic>>[
          _ecJwk(kid: 'nras-es384-1', crv: 'P-384', key: es384Key),
          _ecJwk(kid: 'nras-es256-1', crv: 'P-256', key: es256Key),
          <String, dynamic>{
            'kty': 'RSA',
            'kid': 'nras-rs256-1',
            'n': _b64UrlNoPad(_bigIntToUnsignedBytes(rsaPub.modulus!)),
            'e': _b64UrlNoPad(_bigIntToUnsignedBytes(rsaPub.exponent!)),
          },
        ],
      };

      Future<NvidiaNrasVerificationResult> runNras(
        dynamic attestResponseBody, {
        String? overrideClientNonce,
      }) {
        final adapter = _MockDioAdapter((options) {
          if (options.uri.toString() == VeniceTeeService.nrasJwksUrl) {
            return _jsonResponse(jwksBody);
          }
          expect(options.uri.toString(), VeniceTeeService.nrasAttestUrl);
          return _jsonResponse(attestResponseBody);
        });
        return VeniceTeeService.verifyNvidiaNras(
          Dio()..httpClientAdapter = adapter,
          payload,
          clientNonce: overrideClientNonce ?? clientNonce,
        );
      }

      final validExp =
          DateTime.now().toUtc().add(const Duration(hours: 1)).millisecondsSinceEpoch ~/
              1000;

      // 1. Valid ES384 JWT passes
      final es384Jwt = _signEcJwt(
        claims: <String, dynamic>{
          'iss': 'https://nras.attestation.nvidia.com',
          'exp': validExp,
          'eat_nonce': clientNonce.toUpperCase(),
          'x-nvidia-overall-att-result': true,
          'secboot': true,
        },
        alg: 'ES384',
        kid: 'nras-es384-1',
        key: es384Key,
      );
      final es384Res = await runNras(<dynamic>[
        <dynamic>['JWT', es384Jwt],
      ]);
      expect(es384Res.verified, isTrue);
      expect(es384Res.signatureVerified, isTrue);
      expect(es384Res.nonceMatched, isTrue);
      expect(es384Res.overallResult, isTrue);

      // 2. Valid ES256 JWT passes
      final es256Jwt = _signEcJwt(
        claims: <String, dynamic>{
          'iss': 'https://nras.attestation.nvidia.com',
          'exp': validExp,
          'eat_nonce': clientNonce,
          'x-nvidia-overall-att-result': true,
        },
        alg: 'ES256',
        kid: 'nras-es256-1',
        key: es256Key,
      );
      final es256Res = await runNras(<dynamic>[
        <dynamic>['JWT', es256Jwt],
      ]);
      expect(es256Res.verified, isTrue);
      expect(es256Res.signatureVerified, isTrue);

      // 3. Valid RS256 JWT passes
      final rs256Jwt = signRs256Jwt(
        <String, dynamic>{
          'iss': 'https://nras.attestation.nvidia.com',
          'exp': validExp,
          'eat_nonce': clientNonce,
          'x-nvidia-overall-att-result': true,
        },
        'nras-rs256-1',
      );
      final rs256Res = await runNras(<dynamic>[
        <dynamic>['JWT', rs256Jwt],
      ]);
      expect(rs256Res.verified, isTrue);
      expect(rs256Res.signatureVerified, isTrue);

      // 3b. Missing or wrong iss MUST be rejected (R15)
      final badIssJwt = _signEcJwt(
        claims: <String, dynamic>{
          'iss': 'https://evil.example.com',
          'exp': validExp,
          'eat_nonce': clientNonce,
          'x-nvidia-overall-att-result': true,
        },
        alg: 'ES384',
        kid: 'nras-es384-1',
        key: es384Key,
      );
      final badIssRes = await runNras(<dynamic>[
        <dynamic>['JWT', badIssJwt],
      ]);
      expect(badIssRes.verified, isFalse);
      expect(badIssRes.error, contains('issuer'));

      // 3c. Missing exp MUST be rejected (R15)
      final noExpJwt = _signEcJwt(
        claims: <String, dynamic>{
          'iss': 'https://nras.attestation.nvidia.com',
          'eat_nonce': clientNonce,
          'x-nvidia-overall-att-result': true,
        },
        alg: 'ES384',
        kid: 'nras-es384-1',
        key: es384Key,
      );
      final noExpRes = await runNras(<dynamic>[
        <dynamic>['JWT', noExpJwt],
      ]);
      expect(noExpRes.verified, isFalse);
      expect(noExpRes.error, contains('exp'));

      // 4. Forged JWT signature MUST be rejected
      final forgedParts = es384Jwt.split('.');
      final forgedSig = forgedParts[2].substring(0, forgedParts[2].length - 1) +
          (forgedParts[2].endsWith('A') ? 'B' : 'A');
      final forgedRes = await runNras(<dynamic>[
        <dynamic>['JWT', '${forgedParts[0]}.${forgedParts[1]}.$forgedSig'],
      ]);
      expect(forgedRes.verified, isFalse);
      expect(forgedRes.signatureVerified, isFalse);
      expect(forgedRes.error, contains('signature'));

      // 5. Wrong eat_nonce MUST be rejected even if signature is valid and matches payload.nonce
      final wrongNonceJwt = _signEcJwt(
        claims: <String, dynamic>{
          'iss': 'https://nras.attestation.nvidia.com',
          'exp': validExp,
          'eat_nonce': 'deadbeef' * 8,
          'x-nvidia-overall-att-result': true,
        },
        alg: 'ES384',
        kid: 'nras-es384-1',
        key: es384Key,
      );
      final wrongNonceRes = await runNras(<dynamic>[
        <dynamic>['JWT', wrongNonceJwt],
      ]);
      expect(wrongNonceRes.verified, isFalse);
      expect(wrongNonceRes.signatureVerified, isTrue);
      expect(wrongNonceRes.nonceMatched, isFalse);
      expect(wrongNonceRes.error, contains('eat_nonce'));

      // 6. Unsigned JSON claims map or alg=none MUST be rejected
      final unsignedRes = await runNras(<String, dynamic>{
        'eat_nonce': clientNonce,
        'x-nvidia-overall-att-result': true,
      });
      expect(unsignedRes.verified, isFalse);

      // 7. Empty clientNonce MUST be rejected
      final emptyNonceRes = await runNras(
        <dynamic>[
          <dynamic>['JWT', es384Jwt],
        ],
        overrideClientNonce: '',
      );
      expect(emptyNonceRes.verified, isFalse);
    });
  });
}
