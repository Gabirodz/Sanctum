import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/models/tee_attestation.dart';
import 'package:native_tavern/domain/services/tee/tee_attestation_crypto.dart';
import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';

/// Parsed RFC 5280 X.509 Certificate Revocation List (`CertificateList`).
class ParsedX509Crl {
  final Uint8List rawDer;
  final Uint8List tbsDer;
  final Uint8List issuerDer;
  final DateTime thisUpdate;
  final DateTime nextUpdate;
  final String signatureAlgorithmOid;
  final Uint8List signatureBytes;
  final BigInt? crlNumber;

  /// Normalized lowercase hex serial numbers of revoked certificates.
  final Set<String> revokedSerialsHex;

  const ParsedX509Crl({
    required this.rawDer,
    required this.tbsDer,
    required this.issuerDer,
    required this.thisUpdate,
    required this.nextUpdate,
    required this.signatureAlgorithmOid,
    required this.signatureBytes,
    this.crlNumber,
    required this.revokedSerialsHex,
  });
}

/// Cached DER CRL entry with fetch timestamp.
class CachedIntelCrlEntry {
  final Uint8List derBytes;
  final DateTime fetchedAt;

  const CachedIntelCrlEntry({
    required this.derBytes,
    required this.fetchedAt,
  });

  Map<String, dynamic> toJson() => <String, dynamic>{
        'derBase64': base64Encode(derBytes),
        'fetchedAt': fetchedAt.toUtc().toIso8601String(),
      };

  static CachedIntelCrlEntry? fromJson(Map<String, dynamic> json) {
    final derB64 = json['derBase64'] as String?;
    final fetchedRaw = json['fetchedAt'] as String?;
    if (derB64 == null || derB64.isEmpty || fetchedRaw == null) return null;
    final fetchedAt = DateTime.tryParse(fetchedRaw)?.toUtc();
    if (fetchedAt == null) return null;
    try {
      final bytes = Uint8List.fromList(base64Decode(derB64));
      if (bytes.isEmpty) return null;
      return CachedIntelCrlEntry(derBytes: bytes, fetchedAt: fetchedAt);
    } catch (_) {
      return null;
    }
  }
}

/// Result of checking a TDX quote's PCK certificate chain against Intel PCS
/// PCK CRL (`processor` / `platform`) and Intel SGX Root CA CRL.
class IntelCrlVerificationResult {
  final bool passed;
  final bool revoked;
  final bool fromCache;
  final String? caType;
  final DateTime? nextUpdate;
  final String? error;

  const IntelCrlVerificationResult({
    required this.passed,
    this.revoked = false,
    this.fromCache = false,
    this.caType,
    this.nextUpdate,
    this.error,
  });
}

/// Persistent or in-memory cache for verified Intel PCS DER CRLs.
///
/// Stored under a `vault_`-prefixed `global_states` key so backup imports can
/// never overwrite or inject stale/forged CRLs.
abstract class IntelCrlStore {
  // Keep the original key so existing cached CRLs carry over.
  static const String globalStateKey = 'vault_venice_intel_crl_cache_v1';

  Future<CachedIntelCrlEntry?> read(String cacheKey);

  Future<void> write(String cacheKey, CachedIntelCrlEntry entry);

  Future<void> clear();
}

class MemoryIntelCrlStore implements IntelCrlStore {
  final Map<String, CachedIntelCrlEntry> _entries =
      <String, CachedIntelCrlEntry>{};

  @override
  Future<CachedIntelCrlEntry?> read(String cacheKey) async =>
      _entries[cacheKey];

  @override
  Future<void> write(String cacheKey, CachedIntelCrlEntry entry) async {
    _entries[cacheKey] = entry;
  }

  @override
  Future<void> clear() async => _entries.clear();
}

/// Durable SQLCipher-backed CRL cache stored in `global_states`.
class DatabaseIntelCrlStore implements IntelCrlStore {
  final AppDatabase _db;
  Future<void> _serialQueue = Future<void>.value();

  DatabaseIntelCrlStore(this._db);

  Future<T> _enqueue<T>(Future<T> Function() action) {
    final next = _serialQueue.then((_) => action());
    _serialQueue = next.then<void>((_) {}, onError: (_, __) {});
    return next;
  }

  Future<Map<String, CachedIntelCrlEntry>> _readAll() async {
    final row = await (_db.select(_db.globalStates)
          ..where((t) => t.key.equals(IntelCrlStore.globalStateKey)))
        .getSingleOrNull();
    if (row == null || row.value.trim().isEmpty) {
      return <String, CachedIntelCrlEntry>{};
    }
    try {
      final decoded = jsonDecode(row.value);
      if (decoded is! Map) return <String, CachedIntelCrlEntry>{};
      final out = <String, CachedIntelCrlEntry>{};
      for (final entry in decoded.entries) {
        if (entry.key is! String || entry.value is! Map) continue;
        final parsed = CachedIntelCrlEntry.fromJson(
          Map<String, dynamic>.from(entry.value as Map),
        );
        if (parsed != null) {
          out[entry.key as String] = parsed;
        }
      }
      return out;
    } catch (_) {
      return <String, CachedIntelCrlEntry>{};
    }
  }

  Future<void> _writeAll(Map<String, CachedIntelCrlEntry> map) async {
    final payload = <String, dynamic>{
      for (final entry in map.entries) entry.key: entry.value.toJson(),
    };
    await _db.into(_db.globalStates).insertOnConflictUpdate(
          GlobalStatesCompanion.insert(
            key: IntelCrlStore.globalStateKey,
            value: jsonEncode(payload),
            updatedAt: DateTime.now().toUtc(),
          ),
        );
  }

  @override
  Future<CachedIntelCrlEntry?> read(String cacheKey) {
    return _enqueue(() async => (await _readAll())[cacheKey]);
  }

  @override
  Future<void> write(String cacheKey, CachedIntelCrlEntry entry) {
    return _enqueue(() async {
      final all = await _readAll();
      all[cacheKey] = entry;
      await _writeAll(all);
    });
  }

  @override
  Future<void> clear() {
    return _enqueue(() async {
      await (_db.delete(_db.globalStates)
            ..where((t) => t.key.equals(IntelCrlStore.globalStateKey)))
          .go();
    });
  }
}

/// Fetches, cryptographically verifies, and caches Intel PCS PCK CRLs
/// (`processor` / `platform`) and the Intel SGX Root CA CRL (H1 / R2 / S6).
class IntelCrlService {
  IntelCrlService._();

  static const String intelPcsPckCrlBaseUrl =
      'https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl';
  static const String intelRootCaCrlUrl =
      'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der';

  static const String _oidEcdsaWithSha256 = '1.2.840.10045.4.3.2';
  static const String _oidEcdsaWithSha384 = '1.2.840.10045.4.3.3';
  static const String _oidPrime256v1 = '1.2.840.10045.3.1.7';
  static const String _oidSecp384r1 = '1.3.132.0.34';
  static const String _oidExtCrlNumber = '2.5.29.20';
  static const String _oidExtDeltaCrlIndicator = '2.5.29.27';
  static const String _oidExtIssuingDistributionPoint = '2.5.29.28';
  static const String _oidExtCertificateIssuer = '2.5.29.29';
  static const String _oidExtAuthorityKeyIdentifier = '2.5.29.35';
  static const String _oidExtCrlReason = '2.5.29.21';
  static const String _oidExtInvalidityDate = '2.5.29.24';

  /// Hard byte cap on downloaded DER/PEM CRLs (2 MiB).
  static const int maxCrlBytes = 2 * 1024 * 1024;

  /// Soft refresh age: while a cached CRL is still before `nextUpdate`, we
  /// avoid network calls for 24h. After 24h we attempt a refresh, falling back
  /// to the still-unexpired cached CRL if Intel PCS is temporarily unreachable.
  static const Duration defaultSoftRefreshAge = Duration(hours: 24);

  /// Small skew tolerance for freshly published CRL `thisUpdate` timestamps.
  static const Duration _thisUpdateClockSkew = Duration(minutes: 5);

  static final RegExp _pemCrlPattern = RegExp(
    r'-----BEGIN X509 CRL-----([\s\S]*?)-----END X509 CRL-----',
  );
  static final RegExp _hexOnlyPattern = RegExp(r'^(?:[0-9a-fA-F]{2})+$');

  /// Normalizes an X.509 certificate serial number [BigInt] to lowercase hex
  /// without leading zeros (except `'0'` for zero).
  static String normalizeSerialHex(BigInt serial) {
    return serial.toRadixString(16).toLowerCase();
  }

  /// Decodes raw DER, PEM (`-----BEGIN X509 CRL-----`), or hex-encoded DER
  /// into canonical DER bytes. Returns `null` if malformed.
  static Uint8List? decodeCrlBytes(Uint8List rawBytes) {
    if (rawBytes.isEmpty || rawBytes.length > maxCrlBytes) return null;
    // Fast path: DER SEQUENCE starts with tag 0x30.
    if (rawBytes[0] == 0x30) {
      return rawBytes;
    }
    try {
      final text = utf8.decode(rawBytes).trim();
      final pemMatches = _pemCrlPattern.allMatches(text).toList();
      if (pemMatches.isNotEmpty) {
        if (pemMatches.length != 1) return null;
        final stripped = text.replaceAll(_pemCrlPattern, '').trim();
        if (stripped.isNotEmpty) return null;
        final body =
            pemMatches.first.group(1)?.replaceAll(RegExp(r'\s+'), '') ?? '';
        if (body.isEmpty) return null;
        final decoded =
            Uint8List.fromList(base64.decode(base64.normalize(body)));
        return (decoded.isNotEmpty && decoded[0] == 0x30) ? decoded : null;
      }
      final compactHex = text.replaceAll(RegExp(r'\s+'), '');
      if (compactHex.length >= 4 && _hexOnlyPattern.hasMatch(compactHex)) {
        final decoded = TeeAttestationCrypto.parseHex(compactHex);
        if (decoded != null && decoded.isNotEmpty && decoded[0] == 0x30) {
          return decoded;
        }
      }
    } catch (_) {
      return null;
    }
    return null;
  }

  /// Parses an RFC 5280 DER X.509 CRL strictly (requires `nextUpdate` and
  /// matching inner/outer signature algorithms, rejects trailing bytes).
  static ParsedX509Crl? parseX509Crl(Uint8List rawBytes) {
    final derBytes = decodeCrlBytes(rawBytes);
    if (derBytes == null) return null;
    try {
      final parser = ASN1Parser(derBytes);
      final rootObj = parser.nextObject();
      if (parser.hasNext()) return null;
      if (rootObj is! ASN1Sequence ||
          rootObj.elements == null ||
          rootObj.elements!.length != 3) {
        return null;
      }
      final tbsObj = rootObj.elements![0];
      final outerSigAlgObj = rootObj.elements![1];
      final sigValObj = rootObj.elements![2];
      if (tbsObj is! ASN1Sequence ||
          tbsObj.elements == null ||
          tbsObj.encodedBytes == null ||
          outerSigAlgObj is! ASN1Sequence ||
          outerSigAlgObj.elements == null ||
          outerSigAlgObj.elements!.isEmpty ||
          sigValObj is! ASN1BitString ||
          sigValObj.stringValues == null ||
          (sigValObj.unusedbits ?? 0) != 0) {
        return null;
      }
      final outerOidObj = outerSigAlgObj.elements![0];
      if (outerOidObj is! ASN1ObjectIdentifier ||
          outerOidObj.objectIdentifierAsString == null) {
        return null;
      }
      final outerSigAlgOid = outerOidObj.objectIdentifierAsString!;

      final tbsElements = tbsObj.elements!;
      var idx = 0;
      if (tbsElements.isNotEmpty && tbsElements[0] is ASN1Integer) {
        final version = (tbsElements[0] as ASN1Integer).integer?.toInt();
        // RFC 5280: v1 (0) or v2 (1).
        if (version != 0 && version != 1) return null;
        idx = 1;
      }
      // Require signature, issuer, thisUpdate, nextUpdate.
      if (tbsElements.length < idx + 4) return null;

      final innerSigAlgObj = tbsElements[idx];
      final issuerObj = tbsElements[idx + 1];
      final thisUpdateObj = tbsElements[idx + 2];
      final nextUpdateObj = tbsElements[idx + 3];

      if (innerSigAlgObj is! ASN1Sequence ||
          innerSigAlgObj.elements == null ||
          innerSigAlgObj.elements!.isEmpty ||
          issuerObj.encodedBytes == null) {
        return null;
      }
      final innerOidObj = innerSigAlgObj.elements![0];
      if (innerOidObj is! ASN1ObjectIdentifier ||
          innerOidObj.objectIdentifierAsString != outerSigAlgOid) {
        return null;
      }

      final thisUpdate = _parseAsn1Time(thisUpdateObj)?.toUtc();
      final nextUpdate = _parseAsn1Time(nextUpdateObj)?.toUtc();
      if (thisUpdate == null || nextUpdate == null) return null;
      if (!nextUpdate.isAfter(thisUpdate)) return null;

      final revokedSerials = <String>{};
      var cursor = idx + 4;
      if (cursor < tbsElements.length && tbsElements[cursor] is ASN1Sequence) {
        final revokedSeq = tbsElements[cursor] as ASN1Sequence;
        final entries = revokedSeq.elements ?? const <ASN1Object>[];
        for (final entry in entries) {
          if (entry is! ASN1Sequence ||
              entry.elements == null ||
              entry.elements!.length < 2 ||
              entry.elements!.length > 3) {
            return null;
          }
          final serialObj = entry.elements![0];
          final revDateObj = entry.elements![1];
          if (serialObj is! ASN1Integer || serialObj.integer == null) {
            return null;
          }
          if (_parseAsn1Time(revDateObj) == null) {
            return null;
          }
          if (entry.elements!.length == 3) {
            if (!_validateCrlEntryExtensions(entry.elements![2])) {
              return null;
            }
          }
          revokedSerials.add(normalizeSerialHex(serialObj.integer!));
        }
        cursor++;
      }

      // Optional [0] EXPLICIT crlExtensions (tag 0xA0) only.
      BigInt? crlNumber;
      if (cursor < tbsElements.length) {
        final extWrapper = tbsElements[cursor];
        if (extWrapper.tag != 0xA0 || cursor + 1 != tbsElements.length) {
          return null;
        }
        final extResult = _parseAndValidateCrlExtensions(extWrapper);
        if (extResult == null) {
          return null;
        }
        crlNumber = extResult.crlNumber;
      }

      return ParsedX509Crl(
        rawDer: derBytes,
        tbsDer: tbsObj.encodedBytes!,
        issuerDer: issuerObj.encodedBytes!,
        thisUpdate: thisUpdate,
        nextUpdate: nextUpdate,
        signatureAlgorithmOid: outerSigAlgOid,
        signatureBytes: Uint8List.fromList(sigValObj.stringValues!),
        crlNumber: crlNumber,
        revokedSerialsHex: Set<String>.unmodifiable(revokedSerials),
      );
    } catch (_) {
      return null;
    }
  }

  /// Cryptographically verifies [crl] against the expected issuer DN, issuer
  /// EC public key, and validity window (`thisUpdate <= now <= nextUpdate`).
  static String? verifyParsedCrl({
    required ParsedX509Crl crl,
    required Uint8List expectedIssuerSubjectDer,
    required Uint8List issuerEcPublicKey,
    required String issuerEcCurveOid,
    required DateTime now,
    required String label,
  }) {
    if (!TeeAttestationCrypto.constantTimeEquals(
      crl.issuerDer,
      expectedIssuerSubjectDer,
    )) {
      return '$label issuer DN does not match expected CA subject DN.';
    }
    if (now.add(_thisUpdateClockSkew).isBefore(crl.thisUpdate)) {
      return '$label is not yet valid (thisUpdate=${crl.thisUpdate.toIso8601String()}).';
    }
    if (now.isAfter(crl.nextUpdate)) {
      return '$label has expired (nextUpdate=${crl.nextUpdate.toIso8601String()}).';
    }
    if (!_verifyCrlEcSignature(
      crl: crl,
      issuerEcPublicKey: issuerEcPublicKey,
      issuerCurveOid: issuerEcCurveOid,
    )) {
      return '$label cryptographic signature verification failed.';
    }
    return null;
  }

  /// Checks both the Intel PCS PCK CRL (`processor` / `platform`) for the PCK
  /// leaf certificate and the Intel SGX Root CA CRL for the intermediate CA,
  /// using [store] to cache verified DER CRLs until `nextUpdate`.
  ///
  /// Fails closed if either CRL cannot be fetched/verified, is expired, or
  /// lists the leaf or intermediate serial number as revoked.
  static Future<IntelCrlVerificationResult> verifyPckChainRevocation(
    Dio dio, {
    required IntelPckChainCrlInfo chainInfo,
    required IntelCrlStore store,
    DateTime? verificationTime,
    Duration softRefreshAge = defaultSoftRefreshAge,
    String pckCrlBaseUrl = intelPcsPckCrlBaseUrl,
    String rootCaCrlUrl = intelRootCaCrlUrl,
  }) async {
    final now = (verificationTime ?? DateTime.now()).toUtc();
    final caType = chainInfo.pckCaType;
    if (caType != 'processor' && caType != 'platform') {
      return const IntelCrlVerificationResult(
        passed: false,
        error:
            'Could not determine Intel PCK CA type (processor/platform) from intermediate CA certificate.',
      );
    }

    if (!chainInfo.intermediateCanSignCrl) {
      return IntelCrlVerificationResult(
        passed: false,
        caType: caType,
        error: 'Intel PCK Intermediate CA certificate lacks cRLSign KeyUsage.',
      );
    }
    if (!chainInfo.rootCanSignCrl) {
      return IntelCrlVerificationResult(
        passed: false,
        caType: caType,
        error: 'Intel SGX Root CA certificate lacks cRLSign KeyUsage.',
      );
    }

    final interKey = chainInfo.intermediateEcPublicKeyBytes;
    final interCurve = chainInfo.intermediateEcCurveOid;
    final rootKey = chainInfo.rootEcPublicKeyBytes;
    final rootCurve = chainInfo.rootEcCurveOid;
    if (interKey == null ||
        interCurve == null ||
        rootKey == null ||
        rootCurve == null) {
      return IntelCrlVerificationResult(
        passed: false,
        caType: caType,
        error:
            'Missing EC public key in PCK chain; cannot verify Intel CRL signatures.',
      );
    }

    final pckUrl = '$pckCrlBaseUrl?ca=$caType&encoding=der';
    final pckRes = await _loadOrFetchVerifiedCrl(
      dio,
      store: store,
      cacheKey: 'pck_$caType',
      url: pckUrl,
      expectedIssuerSubjectDer: chainInfo.intermediateSubjectDer,
      issuerEcPublicKey: interKey,
      issuerEcCurveOid: interCurve,
      now: now,
      softRefreshAge: softRefreshAge,
      label: 'Intel PCK ($caType) CRL',
    );
    if (pckRes.crl == null) {
      return IntelCrlVerificationResult(
        passed: false,
        caType: caType,
        error: pckRes.error ?? 'Intel PCK ($caType) CRL verification failed.',
      );
    }

    if (pckRes.crl!.revokedSerialsHex.contains(chainInfo.leafSerialHex)) {
      return IntelCrlVerificationResult(
        passed: false,
        revoked: true,
        fromCache: pckRes.fromCache,
        caType: caType,
        nextUpdate: pckRes.crl!.nextUpdate,
        error:
            'Intel PCK leaf certificate (serial ${chainInfo.leafSerialHex}) is REVOKED in Intel PCK ($caType) CRL.',
      );
    }

    final rootRes = await _loadOrFetchVerifiedCrl(
      dio,
      store: store,
      cacheKey: 'root_ca',
      url: rootCaCrlUrl,
      expectedIssuerSubjectDer: chainInfo.intermediateIssuerDer,
      issuerEcPublicKey: rootKey,
      issuerEcCurveOid: rootCurve,
      now: now,
      softRefreshAge: softRefreshAge,
      label: 'Intel SGX Root CA CRL',
    );
    if (rootRes.crl == null) {
      return IntelCrlVerificationResult(
        passed: false,
        caType: caType,
        error: rootRes.error ?? 'Intel SGX Root CA CRL verification failed.',
      );
    }

    if (rootRes.crl!.revokedSerialsHex
        .contains(chainInfo.intermediateSerialHex)) {
      return IntelCrlVerificationResult(
        passed: false,
        revoked: true,
        fromCache: rootRes.fromCache,
        caType: caType,
        nextUpdate: rootRes.crl!.nextUpdate,
        error:
            'Intel PCK Intermediate CA certificate (serial ${chainInfo.intermediateSerialHex}) is REVOKED in Intel SGX Root CA CRL.',
      );
    }

    final earliestNextUpdate =
        pckRes.crl!.nextUpdate.isBefore(rootRes.crl!.nextUpdate)
            ? pckRes.crl!.nextUpdate
            : rootRes.crl!.nextUpdate;

    return IntelCrlVerificationResult(
      passed: true,
      revoked: false,
      fromCache: pckRes.fromCache && rootRes.fromCache,
      caType: caType,
      nextUpdate: earliestNextUpdate,
    );
  }

  static Future<({ParsedX509Crl? crl, bool fromCache, String? error})>
      _loadOrFetchVerifiedCrl(
    Dio dio, {
    required IntelCrlStore store,
    required String cacheKey,
    required String url,
    required Uint8List expectedIssuerSubjectDer,
    required Uint8List issuerEcPublicKey,
    required String issuerEcCurveOid,
    required DateTime now,
    required Duration softRefreshAge,
    required String label,
  }) async {
    ParsedX509Crl? validCachedCrl;
    DateTime? cachedFetchedAt;

    try {
      final cached = await store.read(cacheKey);
      if (cached != null) {
        final parsed = parseX509Crl(cached.derBytes);
        if (parsed != null) {
          final err = verifyParsedCrl(
            crl: parsed,
            expectedIssuerSubjectDer: expectedIssuerSubjectDer,
            issuerEcPublicKey: issuerEcPublicKey,
            issuerEcCurveOid: issuerEcCurveOid,
            now: now,
            label: label,
          );
          if (err == null) {
            validCachedCrl = parsed;
            cachedFetchedAt = cached.fetchedAt;
          }
        }
      }
    } catch (_) {
      // Cache read failure falls through to online fetch.
    }

    // Fresh unexpired cache hit -> skip network.
    if (validCachedCrl != null &&
        cachedFetchedAt != null &&
        !now.isBefore(cachedFetchedAt) &&
        now.difference(cachedFetchedAt) < softRefreshAge) {
      return (crl: validCachedCrl, fromCache: true, error: null);
    }

    // Fetch fresh CRL from Intel PCS over strict HTTPS (no redirects, 2 MiB cap).
    final fetched = await _fetchBoundedCrlBytes(dio, url: url, label: label);
    if (fetched.bytes != null) {
      final parsed = parseX509Crl(fetched.bytes!);
      if (parsed == null) {
        if (validCachedCrl != null) {
          return (crl: validCachedCrl, fromCache: true, error: null);
        }
        return (
          crl: null,
          fromCache: false,
          error: '$label downloaded from Intel PCS was malformed.',
        );
      }
      final verifyError = verifyParsedCrl(
        crl: parsed,
        expectedIssuerSubjectDer: expectedIssuerSubjectDer,
        issuerEcPublicKey: issuerEcPublicKey,
        issuerEcCurveOid: issuerEcCurveOid,
        now: now,
        label: label,
      );
      if (verifyError != null) {
        return (crl: null, fromCache: false, error: verifyError);
      }
      // UC1-3: Prevent CRL rollback — reject any freshly fetched CRL that
      // regresses CRLNumber or thisUpdate relative to our verified cached CRL.
      if (validCachedCrl != null) {
        if (parsed.crlNumber != null &&
            validCachedCrl.crlNumber != null &&
            parsed.crlNumber! < validCachedCrl.crlNumber!) {
          return (
            crl: null,
            fromCache: false,
            error:
                '$label rollback detected (CRLNumber ${parsed.crlNumber} < cached ${validCachedCrl.crlNumber}).',
          );
        }
        if (parsed.thisUpdate.isBefore(validCachedCrl.thisUpdate)) {
          return (
            crl: null,
            fromCache: false,
            error:
                '$label rollback detected (thisUpdate ${parsed.thisUpdate.toIso8601String()} < cached ${validCachedCrl.thisUpdate.toIso8601String()}).',
          );
        }
      }
      try {
        await store.write(
          cacheKey,
          CachedIntelCrlEntry(derBytes: parsed.rawDer, fetchedAt: now),
        );
      } catch (_) {
        // Best-effort persistence; the verified CRL is still valid for this call.
      }
      return (crl: parsed, fromCache: false, error: null);
    }

    // Soft-refresh fallback: if Intel PCS is temporarily unreachable but we
    // hold a cryptographically verified CRL still before `nextUpdate`, use it.
    if (validCachedCrl != null) {
      return (crl: validCachedCrl, fromCache: true, error: null);
    }

    return (
      crl: null,
      fromCache: false,
      error: fetched.error ?? 'Failed to fetch $label from Intel PCS.',
    );
  }

  static Future<({Uint8List? bytes, String? error})> _fetchBoundedCrlBytes(
    Dio dio, {
    required String url,
    required String label,
  }) async {
    final uri = Uri.tryParse(url);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'https' ||
        uri.host.isEmpty) {
      return (bytes: null, error: '$label URL must use HTTPS.');
    }
    try {
      final response = await dio.get<ResponseBody>(
        url,
        options: Options(
          responseType: ResponseType.stream,
          followRedirects: false,
          receiveTimeout: const Duration(seconds: 15),
          sendTimeout: const Duration(seconds: 15),
          headers: const <String, String>{
            'accept': 'application/pkix-crl, application/octet-stream, */*',
          },
        ),
      );
      final status = response.statusCode ?? 0;
      final body = response.data;
      if (status != 200 || body == null) {
        if (body != null) {
          try {
            await body.stream.drain<void>();
          } catch (_) {}
        }
        return (
          bytes: null,
          error: '$label download failed (HTTP $status).',
        );
      }
      final builder = BytesBuilder(copy: false);
      await for (final chunk in body.stream) {
        if (builder.length + chunk.length > maxCrlBytes) {
          return (
            bytes: null,
            error: '$label exceeded maximum size ($maxCrlBytes bytes).',
          );
        }
        builder.add(chunk);
      }
      final bytes = builder.takeBytes();
      if (bytes.isEmpty) {
        return (bytes: null, error: '$label response was empty.');
      }
      return (bytes: bytes, error: null);
    } on DioException catch (e) {
      final statusCode = e.response?.statusCode;
      return (
        bytes: null,
        error: statusCode != null
            ? 'Failed to fetch $label (HTTP $statusCode).'
            : 'Failed to fetch $label: ${e.message ?? e.type.name}',
      );
    } catch (e) {
      return (bytes: null, error: 'Failed to fetch $label: $e');
    }
  }

  static DateTime? _parseAsn1Time(ASN1Object obj) {
    if (obj is ASN1UtcTime) return obj.time;
    if (obj is ASN1GeneralizedTime) return obj.dateTimeValue;
    return null;
  }

  static ({BigInt? crlNumber})? _parseAndValidateCrlExtensions(
    ASN1Object extWrapper,
  ) {
    final wrapperBytes = extWrapper.valueBytes;
    if (wrapperBytes == null) return null;
    final outerParser = ASN1Parser(wrapperBytes);
    final extSeq = outerParser.nextObject();
    if (outerParser.hasNext() ||
        extSeq is! ASN1Sequence ||
        extSeq.elements == null) {
      return null;
    }
    final seenOids = <String>{};
    BigInt? crlNumber;
    for (final extItem in extSeq.elements!) {
      if (extItem is! ASN1Sequence ||
          extItem.elements == null ||
          extItem.elements!.length < 2 ||
          extItem.elements!.length > 3) {
        return null;
      }
      final oidObj = extItem.elements![0];
      if (oidObj is! ASN1ObjectIdentifier ||
          oidObj.objectIdentifierAsString == null) {
        return null;
      }
      final oid = oidObj.objectIdentifierAsString!;
      if (!seenOids.add(oid)) return null;

      var critical = false;
      if (extItem.elements!.length == 3) {
        final critObj = extItem.elements![1];
        if (critObj is! ASN1Boolean) return null;
        critical = critObj.boolValue ?? false;
      }
      final valObj = extItem.elements!.last;
      if (valObj is! ASN1OctetString || valObj.octets == null) return null;

      // Reject delta CRLs unconditionally: a delta CRL is not a complete base CRL.
      if (oid == _oidExtDeltaCrlIndicator) {
        return null;
      }
      if (oid == _oidExtCrlNumber) {
        final numParser = ASN1Parser(valObj.octets!);
        final numObj = numParser.nextObject();
        if (numParser.hasNext() ||
            numObj is! ASN1Integer ||
            numObj.integer == null ||
            numObj.integer! < BigInt.zero) {
          return null;
        }
        crlNumber = numObj.integer;
        continue;
      }
      if (oid == _oidExtIssuingDistributionPoint) {
        if (!_validateIssuingDistributionPoint(valObj.octets!)) {
          return null;
        }
        continue;
      }
      if (oid == _oidExtAuthorityKeyIdentifier) {
        continue;
      }
      // RFC 5280 §5.2: fail closed on any unrecognized critical CRL extension.
      if (critical) {
        return null;
      }
    }
    return (crlNumber: crlNumber);
  }

  /// Rejects partial-scope or indirect CRLs via `IssuingDistributionPoint`
  /// (`onlySomeReasons` [3], `indirectCRL` [4], `onlyContainsAttributeCerts` [5]).
  static bool _validateIssuingDistributionPoint(Uint8List octets) {
    try {
      final parser = ASN1Parser(octets);
      final seq = parser.nextObject();
      if (parser.hasNext() || seq is! ASN1Sequence || seq.elements == null) {
        return false;
      }
      for (final elem in seq.elements!) {
        final tag = elem.tag;
        if (tag == null) return false;
        final tagNum = tag & 0x1f;
        // [3] onlySomeReasons, [4] indirectCRL, [5] onlyContainsAttributeCerts
        if (tagNum == 3 || tagNum == 4 || tagNum == 5) {
          return false;
        }
      }
      return true;
    } catch (_) {
      return false;
    }
  }

  static bool _validateCrlEntryExtensions(ASN1Object entryExtObj) {
    if (entryExtObj is! ASN1Sequence || entryExtObj.elements == null) {
      return false;
    }
    final seenOids = <String>{};
    for (final extItem in entryExtObj.elements!) {
      if (extItem is! ASN1Sequence ||
          extItem.elements == null ||
          extItem.elements!.length < 2 ||
          extItem.elements!.length > 3) {
        return false;
      }
      final oidObj = extItem.elements![0];
      if (oidObj is! ASN1ObjectIdentifier ||
          oidObj.objectIdentifierAsString == null) {
        return false;
      }
      final oid = oidObj.objectIdentifierAsString!;
      if (!seenOids.add(oid)) return false;

      var critical = false;
      if (extItem.elements!.length == 3) {
        final critObj = extItem.elements![1];
        if (critObj is! ASN1Boolean) return false;
        critical = critObj.boolValue ?? false;
      }
      final valObj = extItem.elements!.last;
      if (valObj is! ASN1OctetString || valObj.octets == null) return false;

      // Reject indirect CRL certificateIssuer entry extension and any unknown
      // critical entry extension (RFC 5280 §5.3).
      if (oid == _oidExtCertificateIssuer) return false;
      if (critical && oid != _oidExtCrlReason && oid != _oidExtInvalidityDate) {
        return false;
      }
    }
    return true;
  }

  static bool _verifyCrlEcSignature({
    required ParsedX509Crl crl,
    required Uint8List issuerEcPublicKey,
    required String issuerCurveOid,
  }) {
    try {
      final sigParser = ASN1Parser(crl.signatureBytes);
      final sigObj = sigParser.nextObject();
      if (sigParser.hasNext() ||
          sigObj is! ASN1Sequence ||
          sigObj.elements == null ||
          sigObj.elements!.length != 2 ||
          sigObj.elements![0] is! ASN1Integer ||
          sigObj.elements![1] is! ASN1Integer) {
        return false;
      }
      final r = (sigObj.elements![0] as ASN1Integer).integer;
      final s = (sigObj.elements![1] as ASN1Integer).integer;
      if (r == null || s == null) return false;

      final Digest digest;
      if (crl.signatureAlgorithmOid == _oidEcdsaWithSha256) {
        digest = SHA256Digest();
      } else if (crl.signatureAlgorithmOid == _oidEcdsaWithSha384) {
        digest = SHA384Digest();
      } else {
        return false;
      }

      if (issuerCurveOid == _oidPrime256v1) {
        return TeeAttestationCrypto.verifyEcdsaP256Signature(
          message: crl.tbsDer,
          r: r,
          s: s,
          publicKey64Or65: issuerEcPublicKey,
          digest: digest,
        );
      }
      if (issuerCurveOid == _oidSecp384r1) {
        return TeeAttestationCrypto.verifyEcdsaP384Signature(
          message: crl.tbsDer,
          r: r,
          s: s,
          publicKey96Or97: issuerEcPublicKey,
          digest: digest,
        );
      }
      return false;
    } catch (_) {
      return false;
    }
  }
}
