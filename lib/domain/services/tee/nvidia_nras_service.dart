import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:native_tavern/domain/models/tee_attestation.dart';

import 'tee_attestation_crypto.dart';

/// Verifies the NVIDIA NRAS verdict and binds it to the caller's nonce.
class NvidiaNrasService {
  NvidiaNrasService._();

  static const String nrasAttestUrl =
      'https://nras.attestation.nvidia.com/v3/attest/gpu';
  static const String nrasJwksUrl =
      'https://nras.attestation.nvidia.com/.well-known/jwks.json';

  static const String expectedNrasIssuer =
      'https://nras.attestation.nvidia.com';

  /// Submits [payload] directly to NVIDIA's Remote Attestation Service (NRAS
  /// v3), fetches NVIDIA's JWKS from [jwksUrl], cryptographically verifies the
  /// returned JWT signature (`ES384`, `ES256`, or `RS256`), enforces
  /// `eat_nonce == clientNonce`, and parses `x-nvidia-overall-att-result`.
  static Future<NvidiaNrasVerificationResult> verify(
    Dio dio,
    NvidiaPayload payload, {
    required String clientNonce,
    String jwksUrl = nrasJwksUrl,
    DateTime? verificationTime,
  }) async {
    final now = (verificationTime ?? DateTime.now()).toUtc();
    final normalizedClientNonce = _normalizeHex(clientNonce);
    final defaultArch = payload.arch.isNotEmpty ? payload.arch : null;

    if (normalizedClientNonce.isEmpty) {
      return NvidiaNrasVerificationResult(
        verified: false,
        gpuArch: defaultArch,
        error:
            'Client attestation nonce is required to verify NVIDIA NRAS GPU attestation.',
        checkedAt: now,
      );
    }

    final jwksUri = Uri.tryParse(jwksUrl);
    if (jwksUri == null || jwksUri.scheme.toLowerCase() != 'https') {
      return NvidiaNrasVerificationResult(
        verified: false,
        gpuArch: defaultArch,
        error: 'NVIDIA NRAS JWKS URL must use HTTPS.',
        checkedAt: now,
      );
    }

    try {
      final response = await dio.post<dynamic>(
        nrasAttestUrl,
        data: payload.toJson(),
        options: Options(
          headers: const <String, String>{
            'accept': 'application/json',
            'content-type': 'application/json',
          },
          followRedirects: false,
        ),
      );

      final jwtToken = _extractNrasJwt(response.data);
      if (jwtToken == null) {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch,
          error:
              'NRAS response did not contain a signed JWT token; refusing unverified claims.',
          checkedAt: now,
        );
      }

      final parts = jwtToken.trim().split('.');
      if (parts.length != 3 || parts.any((p) => p.isEmpty)) {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch,
          error: 'NRAS JWT token is malformed.',
          checkedAt: now,
        );
      }

      final header = _decodeBase64UrlJsonObject(parts[0]);
      final claims = _decodeBase64UrlJsonObject(parts[1]);
      final signatureBytes = _decodeBase64UrlBytes(parts[2]);
      if (header == null || claims == null || signatureBytes == null) {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch,
          error: 'Could not decode NRAS JWT header, payload, or signature.',
          checkedAt: now,
        );
      }

      final alg = _nonEmptyString(header['alg']);
      final kid = _nonEmptyString(header['kid']);
      if (alg == null || (alg != 'ES384' && alg != 'ES256' && alg != 'RS256')) {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error:
              'Unsupported or insecure NRAS JWT algorithm "${alg ?? 'missing'}" (allowed: ES384, ES256, RS256).',
          checkedAt: now,
        );
      }
      if (kid == null) {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error: 'NRAS JWT header is missing a key identifier (kid).',
          checkedAt: now,
        );
      }

      // Fetch NVIDIA JWKS and locate matching key by kid.
      final jwksResponse = await dio.get<dynamic>(
        jwksUrl,
        options: Options(
          headers: const <String, String>{'accept': 'application/json'},
          followRedirects: false,
        ),
      );
      final dynamic rawJwks = jwksResponse.data is String
          ? jsonDecode(jwksResponse.data as String)
          : jwksResponse.data;
      if (rawJwks is! Map<dynamic, dynamic> || rawJwks['keys'] is! List) {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error: 'NVIDIA NRAS JWKS response did not contain a valid keys list.',
          checkedAt: now,
        );
      }

      Map<String, dynamic>? matchedJwk;
      for (final item in rawJwks['keys'] as List<dynamic>) {
        if (item is Map<dynamic, dynamic>) {
          final jwkMap = _asStringMap(item);
          if (_nonEmptyString(jwkMap['kid']) == kid) {
            matchedJwk = jwkMap;
            break;
          }
        }
      }
      if (matchedJwk == null) {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error:
              'No matching signing key found in NVIDIA NRAS JWKS for kid "$kid".',
          checkedAt: now,
        );
      }

      final jwkUse = _nonEmptyString(matchedJwk['use']);
      if (jwkUse != null && jwkUse != 'sig') {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error:
              'NRAS JWK key use "$jwkUse" is not valid for signature verification.',
          checkedAt: now,
        );
      }

      final jwkAlg = _nonEmptyString(matchedJwk['alg']);
      if (jwkAlg != null && jwkAlg != alg) {
        return NvidiaNrasVerificationResult(
          verified: false,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error:
              'NRAS JWK algorithm "$jwkAlg" does not match JWT header algorithm "$alg".',
          checkedAt: now,
        );
      }

      final signingInput = Uint8List.fromList(
        ascii.encode('${parts[0]}.${parts[1]}'),
      );
      final sigValid = _verifyJwsSignature(
        alg: alg,
        jwk: matchedJwk,
        signingInput: signingInput,
        signatureBytes: signatureBytes,
      );
      if (!sigValid) {
        return NvidiaNrasVerificationResult(
          verified: false,
          signatureVerified: false,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error:
              'NVIDIA NRAS JWT signature failed cryptographic verification against JWKS key "$kid".',
          checkedAt: now,
        );
      }

      // Enforce issuer (iss) strictly (R15).
      final iss =
          _nonEmptyString(claims['iss'])?.replaceAll(RegExp(r'/+$'), '');
      if (iss != expectedNrasIssuer) {
        return NvidiaNrasVerificationResult(
          verified: false,
          signatureVerified: true,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error:
              'NVIDIA NRAS JWT issuer "${iss ?? 'missing'}" does not match expected "$expectedNrasIssuer".',
          checkedAt: now,
        );
      }

      // Enforce required expiration (exp) and optional nbf (60s clock skew) (R15).
      final nowEpochSec = now.millisecondsSinceEpoch ~/ 1000;
      final exp = _asNullableInt(claims['exp']);
      if (exp == null) {
        return NvidiaNrasVerificationResult(
          verified: false,
          signatureVerified: true,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error: 'NVIDIA NRAS JWT token is missing required exp claim.',
          checkedAt: now,
        );
      }
      if (nowEpochSec > exp + 60) {
        return NvidiaNrasVerificationResult(
          verified: false,
          signatureVerified: true,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error: 'NVIDIA NRAS JWT token has expired.',
          checkedAt: now,
        );
      }
      final nbf = _asNullableInt(claims['nbf']);
      if (nbf != null && nowEpochSec < nbf - 60) {
        return NvidiaNrasVerificationResult(
          verified: false,
          signatureVerified: true,
          gpuArch: defaultArch ?? _nonEmptyString(claims['hwmodel']),
          rawSummary: _buildNrasSummary(claims),
          error: 'NVIDIA NRAS JWT token is not yet valid.',
          checkedAt: now,
        );
      }

      final overallResult = _parseOverallAttResult(
        claims['x-nvidia-overall-att-result'],
      );
      final gpuArch = defaultArch ?? _nonEmptyString(claims['hwmodel']);

      // Bind eat_nonce strictly to the client's attestation nonce.
      final eatNonce = _nonEmptyString(claims['eat_nonce']);
      if (eatNonce == null ||
          _normalizeHex(eatNonce) != normalizedClientNonce) {
        return NvidiaNrasVerificationResult(
          verified: false,
          overallResult: overallResult,
          signatureVerified: true,
          nonceMatched: false,
          gpuArch: gpuArch,
          rawSummary: _buildNrasSummary(claims),
          error:
              'NRAS eat_nonce is missing or does not match the client attestation nonce.',
          checkedAt: now,
        );
      }

      if (overallResult == null) {
        return NvidiaNrasVerificationResult(
          verified: false,
          overallResult: null,
          signatureVerified: true,
          nonceMatched: true,
          gpuArch: gpuArch,
          rawSummary: _buildNrasSummary(claims),
          error: 'NRAS response did not contain x-nvidia-overall-att-result.',
          checkedAt: now,
        );
      }

      return NvidiaNrasVerificationResult(
        verified: overallResult,
        overallResult: overallResult,
        signatureVerified: true,
        nonceMatched: true,
        gpuArch: gpuArch,
        rawSummary: _buildNrasSummary(claims),
        error: overallResult
            ? null
            : 'NVIDIA NRAS reported GPU attestation failure.',
        checkedAt: now,
      );
    } on DioException catch (e) {
      return NvidiaNrasVerificationResult(
        verified: false,
        gpuArch: defaultArch,
        error: 'NVIDIA NRAS request failed: ${e.message ?? e.type.name}',
        checkedAt: now,
      );
    } catch (e) {
      return NvidiaNrasVerificationResult(
        verified: false,
        gpuArch: defaultArch,
        error: 'Failed to verify NVIDIA NRAS response: $e',
        checkedAt: now,
      );
    }
  }

  static bool _verifyJwsSignature({
    required String alg,
    required Map<String, dynamic> jwk,
    required Uint8List signingInput,
    required Uint8List signatureBytes,
  }) {
    final kty = _nonEmptyString(jwk['kty']);
    if (alg == 'ES384') {
      if (kty != 'EC' || _nonEmptyString(jwk['crv']) != 'P-384') return false;
      final x = _decodeBase64UrlFixedLength(_nonEmptyString(jwk['x']), 48);
      final y = _decodeBase64UrlFixedLength(_nonEmptyString(jwk['y']), 48);
      if (x == null || y == null) return false;
      final pub = Uint8List(97)
        ..[0] = 0x04
        ..setRange(1, 49, x)
        ..setRange(49, 97, y);
      return TeeAttestationCrypto.verifyEcdsaP384RawSignature(
        message: signingInput,
        signature96: signatureBytes,
        publicKey96Or97: pub,
      );
    }

    if (alg == 'ES256') {
      if (kty != 'EC' || _nonEmptyString(jwk['crv']) != 'P-256') return false;
      final x = _decodeBase64UrlFixedLength(_nonEmptyString(jwk['x']), 32);
      final y = _decodeBase64UrlFixedLength(_nonEmptyString(jwk['y']), 32);
      if (x == null || y == null) return false;
      final pub = Uint8List(65)
        ..[0] = 0x04
        ..setRange(1, 33, x)
        ..setRange(33, 65, y);
      return TeeAttestationCrypto.verifyEcdsaP256RawSignature(
        message: signingInput,
        signature64: signatureBytes,
        publicKey64Or65: pub,
      );
    }

    if (alg == 'RS256') {
      if (kty != 'RSA') return false;
      final nBytes = _decodeBase64UrlBytes(_nonEmptyString(jwk['n']));
      final eBytes = _decodeBase64UrlBytes(_nonEmptyString(jwk['e']));
      if (nBytes == null ||
          nBytes.isEmpty ||
          eBytes == null ||
          eBytes.isEmpty) {
        return false;
      }
      return TeeAttestationCrypto.verifyRsaPkcs1v15Sha256(
        message: signingInput,
        signature: signatureBytes,
        modulus: _bytesToBigInt(nBytes),
        exponent: _bytesToBigInt(eBytes),
      );
    }

    return false;
  }

  static String? _extractNrasJwt(dynamic data) {
    if (data == null) return null;

    if (data is String) {
      final trimmed = data.trim();
      if (trimmed.isEmpty) return null;
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          return _extractNrasJwt(jsonDecode(trimmed));
        } catch (_) {
          // Fall through to JWT check.
        }
      }
      return _looksLikeJwt(trimmed) ? trimmed : null;
    }

    if (data is List<dynamic>) {
      // NRAS v3 canonical format: [["JWT", "<overall-jwt>"], {"GPU-0": "<jwt>"}]
      if (data.length == 2 &&
          data[0] == 'JWT' &&
          data[1] is String &&
          _looksLikeJwt((data[1] as String).trim())) {
        return (data[1] as String).trim();
      }

      for (final item in data) {
        if (item is List<dynamic> &&
            item.length >= 2 &&
            item[0] == 'JWT' &&
            item[1] is String &&
            _looksLikeJwt((item[1] as String).trim())) {
          return (item[1] as String).trim();
        }
      }

      for (final item in data) {
        final candidate = _extractNrasJwt(item);
        if (candidate != null) return candidate;
      }
      return null;
    }

    if (data is Map<dynamic, dynamic>) {
      final map = _asStringMap(data);
      for (final key in const <String>[
        'JWT',
        'jwt',
        'REMOTE_GPU_CLAIMS',
        'token',
      ]) {
        if (map.containsKey(key)) {
          final candidate = _extractNrasJwt(map[key]);
          if (candidate != null) return candidate;
        }
      }
      for (final value in map.values) {
        final candidate = _extractNrasJwt(value);
        if (candidate != null) return candidate;
      }
    }

    return null;
  }

  static bool _looksLikeJwt(String s) {
    final parts = s.split('.');
    return parts.length == 3 && parts.every((p) => p.isNotEmpty);
  }

  static Uint8List? _decodeBase64UrlBytes(String? encoded) {
    if (encoded == null || encoded.isEmpty) return null;
    try {
      return Uint8List.fromList(base64Url.decode(base64Url.normalize(encoded)));
    } catch (_) {
      return null;
    }
  }

  static Uint8List? _decodeBase64UrlFixedLength(String? encoded, int length) {
    final raw = _decodeBase64UrlBytes(encoded);
    if (raw == null || raw.isEmpty || raw.length > length) return null;
    if (raw.length == length) return raw;
    // Left-pad leading zeros if JWK trimmed leading zero bytes.
    final out = Uint8List(length);
    out.setRange(length - raw.length, length, raw);
    return out;
  }

  static Map<String, dynamic>? _decodeBase64UrlJsonObject(String segment) {
    final bytes = _decodeBase64UrlBytes(segment);
    if (bytes == null) return null;
    try {
      final dynamic decoded = jsonDecode(utf8.decode(bytes));
      if (decoded is Map<dynamic, dynamic>) {
        return _asStringMap(decoded);
      }
      return null;
    } catch (_) {
      return null;
    }
  }

  static bool? _parseOverallAttResult(Object? value) {
    if (value is bool) return value;
    if (value is String) {
      final lower = value.trim().toLowerCase();
      if (lower == 'true') return true;
      if (lower == 'false') return false;
    }
    return null;
  }

  static String _buildNrasSummary(Map<String, dynamic> claims) {
    final summary = <String, dynamic>{};
    for (final key in const <String>[
      'x-nvidia-overall-att-result',
      'iss',
      'eat_nonce',
      'hwmodel',
      'secboot',
      'dbgstat',
      'measres',
    ]) {
      if (claims.containsKey(key)) {
        summary[key] = claims[key];
      }
    }
    final encoded = jsonEncode(summary.isNotEmpty ? summary : claims);
    return encoded.length <= 512 ? encoded : '${encoded.substring(0, 512)}...';
  }

  static String _normalizeHex(String hex) {
    return hex.trim().toLowerCase().replaceFirst(RegExp(r'^0x'), '');
  }

  static BigInt _bytesToBigInt(Uint8List bytes) {
    var result = BigInt.zero;
    for (final b in bytes) {
      result = (result << 8) | BigInt.from(b);
    }
    return result;
  }

  static Map<String, dynamic> _asStringMap(Map<dynamic, dynamic> map) {
    return map.map(
      (dynamic key, dynamic value) =>
          MapEntry<String, dynamic>(key.toString(), value),
    );
  }

  static String? _nonEmptyString(Object? value) {
    if (value == null) return null;
    final str = value.toString();
    return str.isEmpty ? null : str;
  }

  static int? _asNullableInt(Object? value) {
    if (value == null) return null;
    if (value is int) return value;
    if (value is num) return value.toInt();
    return int.tryParse(value.toString());
  }
}
