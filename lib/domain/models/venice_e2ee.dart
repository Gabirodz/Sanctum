/// Models for Venice AI End-to-End Encryption (E2EE) and Trusted Execution
/// Environment (TEE) remote attestation, response signature verification, and
/// NVIDIA Remote Attestation Service (NRAS) GPU verification.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as dart_crypto;

/// Model-level privacy and hardware capability flags reported by Venice
/// `GET /api/v1/models`.
class VeniceModelCapabilities {
  final String id;
  final String? privacy;
  final bool supportsE2EE;
  final bool supportsTeeAttestation;
  final bool supportsReasoning;
  final bool supportsFunctionCalling;
  final bool supportsVision;
  final int? availableContextTokens;

  const VeniceModelCapabilities({
    required this.id,
    this.privacy,
    this.supportsE2EE = false,
    this.supportsTeeAttestation = false,
    this.supportsReasoning = false,
    this.supportsFunctionCalling = false,
    this.supportsVision = false,
    this.availableContextTokens,
  });

  factory VeniceModelCapabilities.fromModelsApiJson(Map<String, dynamic> json) {
    final modelSpec = _asStringMap(json['model_spec']);
    final capabilities = _asStringMap(modelSpec['capabilities']).isNotEmpty
        ? _asStringMap(modelSpec['capabilities'])
        : _asStringMap(json['capabilities']);

    final rawPrivacy =
        modelSpec['privacy'] ?? json['privacy'] ?? capabilities['privacy'];
    String? privacy;
    if (rawPrivacy is String && rawPrivacy.isNotEmpty) {
      privacy = rawPrivacy;
    } else if (rawPrivacy == true) {
      privacy = 'private';
    }

    final rawContextTokens = modelSpec['availableContextTokens'] ??
        modelSpec['available_context_tokens'] ??
        json['availableContextTokens'] ??
        json['available_context_tokens'];

    return VeniceModelCapabilities(
      id: json['id']?.toString() ?? '',
      privacy: privacy,
      supportsE2EE: (capabilities['supportsE2EE'] ??
              capabilities['supports_e2ee']) ==
          true,
      supportsTeeAttestation: (capabilities['supportsTeeAttestation'] ??
              capabilities['supports_tee_attestation']) ==
          true,
      supportsReasoning: (capabilities['supportsReasoning'] ??
              capabilities['supports_reasoning']) ==
          true,
      supportsFunctionCalling: (capabilities['supportsFunctionCalling'] ??
              capabilities['supports_function_calling']) ==
          true,
      supportsVision: (capabilities['supportsVision'] ??
              capabilities['supports_vision']) ==
          true,
      availableContextTokens: _asNullableInt(rawContextTokens),
    );
  }

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'id': id,
      if (privacy != null) 'privacy': privacy,
      'supportsE2EE': supportsE2EE,
      'supportsTeeAttestation': supportsTeeAttestation,
      'supportsReasoning': supportsReasoning,
      'supportsFunctionCalling': supportsFunctionCalling,
      'supportsVision': supportsVision,
      if (availableContextTokens != null)
        'availableContextTokens': availableContextTokens,
    };
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is VeniceModelCapabilities &&
        other.id == id &&
        other.privacy == privacy &&
        other.supportsE2EE == supportsE2EE &&
        other.supportsTeeAttestation == supportsTeeAttestation &&
        other.supportsReasoning == supportsReasoning &&
        other.supportsFunctionCalling == supportsFunctionCalling &&
        other.supportsVision == supportsVision &&
        other.availableContextTokens == availableContextTokens;
  }

  @override
  int get hashCode => Object.hash(
        id,
        privacy,
        supportsE2EE,
        supportsTeeAttestation,
        supportsReasoning,
        supportsFunctionCalling,
        supportsVision,
        availableContextTokens,
      );

  @override
  String toString() =>
      'VeniceModelCapabilities(id: $id, privacy: $privacy, '
      'supportsE2EE: $supportsE2EE, '
      'supportsTeeAttestation: $supportsTeeAttestation)';
}

/// Per-GPU evidence record included in an NVIDIA attestation payload.
class NvidiaEvidence {
  final String certificate;
  final String evidence;
  final String arch;

  const NvidiaEvidence({
    required this.certificate,
    required this.evidence,
    required this.arch,
  });

  factory NvidiaEvidence.fromJson(
    Map<String, dynamic> json, {
    String fallbackArch = '',
  }) {
    final rawArch = json['arch']?.toString();
    return NvidiaEvidence(
      certificate: json['certificate']?.toString() ?? '',
      evidence: json['evidence']?.toString() ?? '',
      arch: (rawArch != null && rawArch.isNotEmpty) ? rawArch : fallbackArch,
    );
  }

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'certificate': certificate,
      'evidence': evidence,
      'arch': arch,
    };
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is NvidiaEvidence &&
        other.certificate == certificate &&
        other.evidence == evidence &&
        other.arch == arch;
  }

  @override
  int get hashCode => Object.hash(certificate, evidence, arch);
}

/// NVIDIA GPU remote attestation payload submitted to NVIDIA NRAS v3.
class NvidiaPayload {
  final String nonce;
  final List<NvidiaEvidence> evidenceList;
  final String arch;

  const NvidiaPayload({
    required this.nonce,
    required this.evidenceList,
    required this.arch,
  });

  factory NvidiaPayload.fromJson(Map<String, dynamic> json) {
    final arch = json['arch']?.toString() ?? '';
    final rawList = json['evidence_list'] ?? json['evidenceList'];
    final evidenceList = <NvidiaEvidence>[];
    if (rawList is List<dynamic>) {
      for (final item in rawList) {
        if (item is Map<dynamic, dynamic>) {
          evidenceList.add(
            NvidiaEvidence.fromJson(
              _asStringMap(item),
              fallbackArch: arch,
            ),
          );
        }
      }
    }
    return NvidiaPayload(
      nonce: json['nonce']?.toString() ?? '',
      evidenceList: List<NvidiaEvidence>.unmodifiable(evidenceList),
      arch: arch,
    );
  }

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'nonce': nonce,
      'evidence_list': evidenceList.map((e) => e.toJson()).toList(),
      'arch': arch,
    };
  }
}

/// Server-side attestation verification summary returned by Venice
/// `GET /api/v1/tee/attestation`.
class ServerVerification {
  final bool? tdxValid;
  final String? tdxError;
  final bool? nvidiaValid;
  final String? nvidiaError;
  final bool? nonceBound;
  final String? nonceError;
  final bool? signingAddressBound;
  final String? verifiedAt;

  const ServerVerification({
    this.tdxValid,
    this.tdxError,
    this.nvidiaValid,
    this.nvidiaError,
    this.nonceBound,
    this.nonceError,
    this.signingAddressBound,
    this.verifiedAt,
  });

  factory ServerVerification.fromJson(Map<String, dynamic> json) {
    final tdx = _asNullableStringMap(json['tdx']);
    final nvidia = _asNullableStringMap(json['nvidia']);
    final nonceBinding = _asNullableStringMap(
      json['nonceBinding'] ?? json['nonce_binding'],
    );
    final signingAddressBinding = _asNullableStringMap(
      json['signingAddressBinding'] ?? json['signing_address_binding'],
    );

    return ServerVerification(
      tdxValid: tdx != null ? tdx['valid'] == true : null,
      tdxError: _nonEmptyString(tdx?['error']),
      nvidiaValid: nvidia != null ? nvidia['valid'] == true : null,
      nvidiaError: _nonEmptyString(nvidia?['error']),
      nonceBound: nonceBinding != null ? nonceBinding['bound'] == true : null,
      nonceError: _nonEmptyString(nonceBinding?['error']),
      signingAddressBound: signingAddressBinding != null
          ? signingAddressBinding['bound'] == true
          : null,
      verifiedAt: _nonEmptyString(json['verifiedAt'] ?? json['verified_at']),
    );
  }

  bool get hasHardwareResult => tdxValid != null || nvidiaValid != null;
}

/// Local cryptographic trust tier established for a Venice TEE attestation.
enum VeniceAttestationTrustLevel {
  /// TDX quote ECDSA P-256 signature, QE report binding, PCK X.509 chain to the
  /// pinned Intel SGX Root CA, local signing-key REPORTDATA binding, local
  /// client-nonce REPORTDATA binding, and non-debug TD attributes all verified
  /// locally. (Note: MRTD/RTMR pinning & online Intel TCB/CRL collateral are
  /// still outside local scope.)
  locallyVerifiedChain,

  /// Local TDX quote structure, non-debug TD attributes, local signing-key
  /// REPORTDATA binding, local client-nonce REPORTDATA binding, and any present
  /// quote ECDSA signature passed, but the full Intel PCK certificate chain /
  /// enclave measurements were not verified locally.
  locallyBoundUnchained,

  /// One or more hard attestation or cryptographic policy checks failed.
  failed,

  /// Attestation has not yet been evaluated.
  unverified,
}

/// Outcome of EIP-191 response signature verification against the attested key.
enum VeniceSignatureStatus {
  /// No response signature check has run yet for the current session.
  none,

  /// Response was received, but its signature has not yet been verified (e.g.
  /// non-strict mode with auto-verify disabled).
  unverified,

  /// EIP-191 signature recovered the exact attested enclave signing address
  /// and matched the expected request+response hash pair.
  verified,

  /// Cryptographic mismatch, malformed signature, or signer-address mismatch.
  failed,

  /// Transient network / HTTP error while fetching `/tee/signature`.
  error,
}

/// Trust-on-first-use (TOFU) status for Venice enclave code measurements
/// (`MRTD` + `RTMR0..RTMR3`) (S6).
enum VeniceTofuPinStatus {
  /// TOFU comparison has not run for the current session.
  none,

  /// First time seeing this `(apiUrl, modelId)` pair: observed measurements
  /// were remembered locally as the TOFU baseline.
  firstUsePinned,

  /// Observed measurements match the previously remembered TOFU pin.
  matched,

  /// Observed measurements DIFFER from the remembered TOFU pin (fail closed
  /// until the user inspects the diff and explicitly accepts the new
  /// fingerprint).
  changed,
}

/// Immutable Intel TDX enclave code measurement set (`MRTD` + `RTMR0..RTMR3`)
/// used for TOFU fingerprinting and change detection (S6).
class VeniceEnclaveMeasurements {
  final String mrtd;
  final String rtmr0;
  final String rtmr1;
  final String rtmr2;
  final String rtmr3;

  const VeniceEnclaveMeasurements({
    required this.mrtd,
    required this.rtmr0,
    required this.rtmr1,
    required this.rtmr2,
    required this.rtmr3,
  });

  static String _normalizeHex(String hex) =>
      hex.trim().toLowerCase().replaceFirst(RegExp(r'^0x'), '');

  factory VeniceEnclaveMeasurements.fromParsedQuote(ParsedTdxQuote quote) {
    return VeniceEnclaveMeasurements(
      mrtd: _normalizeHex(quote.mrtd),
      rtmr0: _normalizeHex(quote.rtmr0),
      rtmr1: _normalizeHex(quote.rtmr1),
      rtmr2: _normalizeHex(quote.rtmr2),
      rtmr3: _normalizeHex(quote.rtmr3),
    );
  }

  factory VeniceEnclaveMeasurements.fromJson(Map<String, dynamic> json) {
    return VeniceEnclaveMeasurements(
      mrtd: _normalizeHex(json['mrtd']?.toString() ?? ''),
      rtmr0: _normalizeHex(json['rtmr0']?.toString() ?? ''),
      rtmr1: _normalizeHex(json['rtmr1']?.toString() ?? ''),
      rtmr2: _normalizeHex(json['rtmr2']?.toString() ?? ''),
      rtmr3: _normalizeHex(json['rtmr3']?.toString() ?? ''),
    );
  }

  String get _normMrtd => _normalizeHex(mrtd);
  String get _normRtmr0 => _normalizeHex(rtmr0);
  String get _normRtmr1 => _normalizeHex(rtmr1);
  String get _normRtmr2 => _normalizeHex(rtmr2);
  String get _normRtmr3 => _normalizeHex(rtmr3);

  /// Canonical pipe-delimited lowercase hex representation over
  /// `mrtd|rtmr0|rtmr1|rtmr2|rtmr3`.
  String get canonicalString =>
      '$_normMrtd|$_normRtmr0|$_normRtmr1|$_normRtmr2|$_normRtmr3';

  /// SHA-256 lowercase hex digest over [canonicalString].
  String get fingerprint =>
      dart_crypto.sha256.convert(utf8.encode(canonicalString)).toString();

  /// Abbreviated SHA-256 fingerprint suitable for UI badges and alerts.
  String get shortFingerprint {
    final fp = fingerprint;
    if (fp.length <= 16) return fp;
    return '${fp.substring(0, 8)}...${fp.substring(fp.length - 8)}';
  }

  /// Names of the measurement registers whose values differ from [other].
  List<String> diffFields(VeniceEnclaveMeasurements other) {
    final diffs = <String>[];
    if (_normMrtd != other._normMrtd) diffs.add('MRTD');
    if (_normRtmr0 != other._normRtmr0) diffs.add('RTMR0');
    if (_normRtmr1 != other._normRtmr1) diffs.add('RTMR1');
    if (_normRtmr2 != other._normRtmr2) diffs.add('RTMR2');
    if (_normRtmr3 != other._normRtmr3) diffs.add('RTMR3');
    return List<String>.unmodifiable(diffs);
  }

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'mrtd': _normMrtd,
      'rtmr0': _normRtmr0,
      'rtmr1': _normRtmr1,
      'rtmr2': _normRtmr2,
      'rtmr3': _normRtmr3,
    };
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is VeniceEnclaveMeasurements &&
        other._normMrtd == _normMrtd &&
        other._normRtmr0 == _normRtmr0 &&
        other._normRtmr1 == _normRtmr1 &&
        other._normRtmr2 == _normRtmr2 &&
        other._normRtmr3 == _normRtmr3;
  }

  @override
  int get hashCode => Object.hash(
        _normMrtd,
        _normRtmr0,
        _normRtmr1,
        _normRtmr2,
        _normRtmr3,
      );

  @override
  String toString() =>
      'VeniceEnclaveMeasurements(fingerprint: $shortFingerprint)';
}

/// Persisted TOFU measurement pin record scoped to an `(apiUrl, modelId)` pair.
class VeniceTofuMeasurementPin {
  final String apiUrl;
  final String modelId;
  final VeniceEnclaveMeasurements measurements;
  final DateTime firstSeenAt;
  final DateTime lastVerifiedAt;

  const VeniceTofuMeasurementPin({
    required this.apiUrl,
    required this.modelId,
    required this.measurements,
    required this.firstSeenAt,
    required this.lastVerifiedAt,
  });

  factory VeniceTofuMeasurementPin.fromJson(Map<String, dynamic> json) {
    final measurementsMap = _asStringMap(json['measurements']);
    final firstSeen = DateTime.tryParse(json['firstSeenAt']?.toString() ?? '')
            ?.toUtc() ??
        DateTime.fromMillisecondsSinceEpoch(0, isUtc: true);
    final lastVerified =
        DateTime.tryParse(json['lastVerifiedAt']?.toString() ?? '')?.toUtc() ??
            firstSeen;
    return VeniceTofuMeasurementPin(
      apiUrl: json['apiUrl']?.toString() ?? '',
      modelId: json['modelId']?.toString() ?? '',
      measurements: VeniceEnclaveMeasurements.fromJson(measurementsMap),
      firstSeenAt: firstSeen,
      lastVerifiedAt: lastVerified,
    );
  }

  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'apiUrl': apiUrl,
      'modelId': modelId,
      'measurements': measurements.toJson(),
      'firstSeenAt': firstSeenAt.toUtc().toIso8601String(),
      'lastVerifiedAt': lastVerifiedAt.toUtc().toIso8601String(),
    };
  }

  VeniceTofuMeasurementPin copyWith({
    String? apiUrl,
    String? modelId,
    VeniceEnclaveMeasurements? measurements,
    DateTime? firstSeenAt,
    DateTime? lastVerifiedAt,
  }) {
    return VeniceTofuMeasurementPin(
      apiUrl: apiUrl ?? this.apiUrl,
      modelId: modelId ?? this.modelId,
      measurements: measurements ?? this.measurements,
      firstSeenAt: firstSeenAt ?? this.firstSeenAt,
      lastVerifiedAt: lastVerifiedAt ?? this.lastVerifiedAt,
    );
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is VeniceTofuMeasurementPin &&
        other.apiUrl == apiUrl &&
        other.modelId == modelId &&
        other.measurements == measurements &&
        other.firstSeenAt.toUtc() == firstSeenAt.toUtc() &&
        other.lastVerifiedAt.toUtc() == lastVerifiedAt.toUtc();
  }

  @override
  int get hashCode => Object.hash(
        apiUrl,
        modelId,
        measurements,
        firstSeenAt.toUtc(),
        lastVerifiedAt.toUtc(),
      );
}

/// Result of verifying an observed enclave measurement set against the local
/// TOFU pin store.
class VeniceTofuCheckResult {
  final VeniceTofuPinStatus status;
  final VeniceTofuMeasurementPin? pinned;
  final VeniceEnclaveMeasurements observed;
  final String? message;

  const VeniceTofuCheckResult({
    required this.status,
    required this.pinned,
    required this.observed,
    this.message,
  });
}

/// Optional measurement allowlist entry pinning expected Intel TDX enclave
/// measurements for a model (R2).
///
/// Any non-empty set requires the quote's corresponding measurement (normalized
/// lowercase hex) to be present in that set. Empty sets act as wildcards.
class VeniceEnclaveMeasurementPin {
  /// Optional model ID this pin applies to (`null` applies to any model).
  final String? modelId;
  final Set<String> allowedMrtd;
  final Set<String> allowedRtmr0;
  final Set<String> allowedRtmr1;
  final Set<String> allowedRtmr2;
  final Set<String> allowedRtmr3;
  final Set<String> allowedMrSeam;
  final Set<String> allowedMrSignerSeam;

  const VeniceEnclaveMeasurementPin({
    this.modelId,
    this.allowedMrtd = const <String>{},
    this.allowedRtmr0 = const <String>{},
    this.allowedRtmr1 = const <String>{},
    this.allowedRtmr2 = const <String>{},
    this.allowedRtmr3 = const <String>{},
    this.allowedMrSeam = const <String>{},
    this.allowedMrSignerSeam = const <String>{},
  });

  /// True only when this pin identifies the guest workload, i.e. it pins
  /// MRTD. MRSEAM / MRSIGNERSEAM identify Intel's TDX module and RTMRs alone
  /// do not fix the initial TD image, so pins without MRTD must never make a
  /// quote count as "measurements pinned" (T-5). Extra RTMR/SEAM sets still
  /// narrow the match when MRTD is pinned.
  bool get hasAnyMeasurement => allowedMrtd.isNotEmpty;

  bool appliesToModel(String targetModelId) =>
      modelId == null || modelId!.isEmpty || modelId == targetModelId;

  bool matchesQuote(ParsedTdxQuote quote) {
    if (!hasAnyMeasurement) return false;
    bool check(Set<String> allowed, String actual) {
      if (allowed.isEmpty) return true;
      final normActual = actual.trim().toLowerCase().replaceFirst(RegExp(r'^0x'), '');
      return allowed.any(
        (v) => v.trim().toLowerCase().replaceFirst(RegExp(r'^0x'), '') == normActual,
      );
    }

    return check(allowedMrtd, quote.mrtd) &&
        check(allowedRtmr0, quote.rtmr0) &&
        check(allowedRtmr1, quote.rtmr1) &&
        check(allowedRtmr2, quote.rtmr2) &&
        check(allowedRtmr3, quote.rtmr3) &&
        check(allowedMrSeam, quote.mrSeam) &&
        check(allowedMrSignerSeam, quote.mrSignerSeam);
  }
}

/// Optional measurement, QE-identity, and TCB-status pinning policy for local
/// Intel TDX attestation verification (R2).
///
/// By default, no measurement pins are shipped until real Venice enclave
/// MRTD/RTMR measurements are configured; in that state, verification proves
/// genuine Intel TDX hardware only and the UI explicitly discloses that
/// Venice's code identity is not pinned.
class VeniceAttestationPinPolicy {
  final List<VeniceEnclaveMeasurementPin> measurementPins;

  /// When true, attestation fails closed if no [measurementPins] entry matches
  /// the requested model and quote measurements (even if [measurementPins] is
  /// empty).
  final bool requireMeasurementPin;

  /// Optional allowlist of expected Intel Quoting Enclave `MRSIGNER` hex values
  /// (64 lowercase hex chars / 32 bytes from QE Report bytes 128..160).
  final Set<String> allowedQeMrSigners;

  /// Optional expected Quoting Enclave `ISVPRODID` (QE Report bytes 256..258).
  final int? expectedQeIsvProdId;

  /// Optional minimum Quoting Enclave `ISVSVN` (QE Report bytes 258..260).
  final int? minQeIsvSvn;

  /// Optional 16-byte component-wise minimum TDX `teeTcbSvn`.
  final Uint8List? minTeeTcbSvn;

  /// Optional set of revoked certificate SHA-256 DER fingerprints (local CRL).
  final Set<String> revokedCertFingerprints;

  const VeniceAttestationPinPolicy({
    this.measurementPins = const <VeniceEnclaveMeasurementPin>[],
    this.requireMeasurementPin = false,
    this.allowedQeMrSigners = const <String>{},
    this.expectedQeIsvProdId,
    this.minQeIsvSvn,
    this.minTeeTcbSvn,
    this.revokedCertFingerprints = const <String>{},
  });

  /// Official Intel PCS TDX Quoting Enclave (`TD_QE`) `MRSIGNER`
  /// fetched from `https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity`.
  static const String intelTdxQeMrSigner =
      'dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5';

  /// Official Intel PCS TDX Quoting Enclave (`TD_QE`) `ISVPRODID`.
  static const int intelTdxQeIsvProdId = 2;

  /// Minimum accepted Intel `TD_QE` `ISVSVN` (rejects uninitialized 0 while
  /// remaining compatible with older production TDX hosts).
  static const int intelTdxQeMinIsvSvn = 1;

  /// Latest UpToDate Intel PCS `TD_QE` `ISVSVN` as of 2026-12-06.
  static const int intelTdxQeLatestIsvSvn = 4;

  static const VeniceAttestationPinPolicy unpinned = VeniceAttestationPinPolicy();

  /// Production Intel TDX Quoting Enclave (`TD_QE`) identity enforcement policy
  /// (S6).
  static const VeniceAttestationPinPolicy defaultIntelQe =
      VeniceAttestationPinPolicy(
    allowedQeMrSigners: <String>{intelTdxQeMrSigner},
    expectedQeIsvProdId: intelTdxQeIsvProdId,
    minQeIsvSvn: intelTdxQeMinIsvSvn,
  );

  bool get hasMeasurementPins =>
      measurementPins.any((p) => p.hasAnyMeasurement);

  bool get hasQeIdentityPolicy =>
      allowedQeMrSigners.isNotEmpty ||
      expectedQeIsvProdId != null ||
      minQeIsvSvn != null;

  bool get hasTcbPolicy =>
      minTeeTcbSvn != null || revokedCertFingerprints.isNotEmpty;

  /// Returns a policy that preserves all existing pins while enforcing
  /// [defaultIntelQe] when this policy does not already specify a custom QE
  /// identity policy.
  VeniceAttestationPinPolicy withDefaultIntelQe() {
    if (hasQeIdentityPolicy) return this;
    return VeniceAttestationPinPolicy(
      measurementPins: measurementPins,
      requireMeasurementPin: requireMeasurementPin,
      allowedQeMrSigners: defaultIntelQe.allowedQeMrSigners,
      expectedQeIsvProdId: defaultIntelQe.expectedQeIsvProdId,
      minQeIsvSvn: defaultIntelQe.minQeIsvSvn,
      minTeeTcbSvn: minTeeTcbSvn,
      revokedCertFingerprints: revokedCertFingerprints,
    );
  }
}

/// X.509 PCK certificate-chain metadata extracted locally from a TDX quote
/// for Intel PCS PCK CRL & Root CA CRL revocation verification (H1 / R2 / S6).
class IntelPckChainCrlInfo {
  /// Normalized lowercase hex serial number of the Leaf PCK certificate.
  final String leafSerialHex;

  /// Normalized lowercase hex serial number of the PCK Intermediate CA cert.
  final String intermediateSerialHex;

  /// `'processor'` or `'platform'`, inferred from the PCK Intermediate CA CN.
  final String? pckCaType;

  /// Exact DER-encoded Subject DN of the PCK Intermediate CA certificate
  /// (must match the PCK CRL's `issuer` DN).
  final Uint8List intermediateSubjectDer;

  /// Exact DER-encoded Issuer DN of the PCK Intermediate CA certificate
  /// (equals the Intel SGX Root CA's Subject DN; must match the Root CA CRL's
  /// `issuer` DN).
  final Uint8List intermediateIssuerDer;

  /// Uncompressed EC public key bytes of the PCK Intermediate CA certificate.
  final Uint8List? intermediateEcPublicKeyBytes;

  /// EC curve OID of the PCK Intermediate CA certificate (e.g., P-256).
  final String? intermediateEcCurveOid;

  /// Uncompressed EC public key bytes of the trusted Root CA certificate.
  final Uint8List? rootEcPublicKeyBytes;

  /// EC curve OID of the trusted Root CA certificate (e.g., P-256).
  final String? rootEcCurveOid;

  /// Whether the PCK Intermediate CA certificate asserts `keyUsage.cRLSign`
  /// (or has no keyUsage extension restricting it).
  final bool intermediateCanSignCrl;

  /// Whether the trusted Root CA certificate asserts `keyUsage.cRLSign`
  /// (or has no keyUsage extension restricting it).
  final bool rootCanSignCrl;

  const IntelPckChainCrlInfo({
    required this.leafSerialHex,
    required this.intermediateSerialHex,
    required this.pckCaType,
    required this.intermediateSubjectDer,
    required this.intermediateIssuerDer,
    this.intermediateEcPublicKeyBytes,
    this.intermediateEcCurveOid,
    this.rootEcPublicKeyBytes,
    this.rootEcCurveOid,
    this.intermediateCanSignCrl = true,
    this.rootCanSignCrl = true,
  });
}

/// Client-side parsed Intel TDX Quote (v4, or v5 with TDX 1.0 / 1.5 TD report)
/// including its signature block and local ECDSA/QE/PCK verification results.
class ParsedTdxQuote {
  static final RegExp _tdAttributesPattern = RegExp(r'^[0-9a-fA-F]{16}$');

  final int version;
  final int attestationKeyType;
  final int teeType;
  final String teeTcbSvn;
  final String mrSeam;
  final String mrSignerSeam;
  final String seamAttributes;
  final String tdAttributes;
  final String xfam;
  final String mrtd;
  final String mrConfigId;
  final String mrOwner;
  final String mrOwnerConfig;
  final String rtmr0;
  final String rtmr1;
  final String rtmr2;
  final String rtmr3;
  final String reportData;

  /// Raw 64-byte (`r || s`) ECDSA P-256 quote signature encoded as 128 hex chars.
  final String? ecdsaSignature;

  /// Raw 64-byte (`x || y`) P-256 attestation public key encoded as 128 hex chars.
  final String? attestationPublicKey;

  /// Certification data type (u16 LE; e.g., `6` = QE Report Certification Data).
  final int? certDataType;

  /// Raw certification data payload from the quote signature block.
  final Uint8List? certData;

  /// Exact signed bytes `quote[0 .. bodyEnd]` (header + v5 descriptor + TD report).
  final Uint8List? signedHeaderAndBody;

  /// Whether non-zero quote ECDSA signature or attestation key bytes were present.
  final bool hasQuoteSignature;

  /// Local P-256 ECDSA verification over [signedHeaderAndBody] using
  /// [attestationPublicKey]. `null` when no non-zero signature bytes are present.
  final bool? tdxQuoteSignatureVerified;

  /// Local QE Report binding check:
  /// `qeReport.reportData[0..32] == SHA-256(attestationPublicKey || qeAuthData)`.
  final bool? qeReportBindingVerified;

  /// Local Leaf PCK cert P-256 ECDSA verification over the embedded 384-byte
  /// QE Report.
  final bool? qeReportSignatureVerified;

  /// Local X.509 PCK certificate chain verification up to a pinned trusted
  /// Root CA (default: Intel SGX Root CA).
  final bool? pckCertChainVerified;

  /// True when an embedded X.509 certificate signature in the chain failed
  /// cryptographic verification (tampered/forged chain -> hard fail).
  final bool certChainSignatureInvalid;

  /// Lowercase SHA-256 DER fingerprint of the root certificate in the PCK chain,
  /// if a PEM chain was parsed.
  final String? rootCaFingerprint;

  /// Lowercase SHA-256 DER fingerprints of every certificate in the PCK chain
  /// (leaf first), used for local revocation / CRL pin checks.
  final List<String> certChainFingerprints;

  /// Quoting Enclave `MRSIGNER` (32 bytes hex) from the embedded 384-byte SGX
  /// QE Report, when `certDataType == 6`.
  final String? qeMrSigner;

  /// Quoting Enclave `MRENCLAVE` (32 bytes hex) from the embedded QE Report.
  final String? qeMrEnclave;

  /// Quoting Enclave `ISVPRODID` (u16 LE) from the embedded QE Report.
  final int? qeIsvProdId;

  /// Quoting Enclave `ISVSVN` (u16 LE) from the embedded QE Report.
  final int? qeIsvSvn;

  /// Whether the embedded Quoting Enclave report has SGX DEBUG attribute set.
  final bool? qeDebugMode;

  /// Human-readable error from local quote cryptographic verification, if any.
  final String? cryptoVerificationError;

  /// Extracted X.509 PCK chain serials & issuer keys for Intel PCS CRL checks.
  final IntelPckChainCrlInfo? pckChainCrlInfo;

  const ParsedTdxQuote({
    required this.version,
    required this.attestationKeyType,
    required this.teeType,
    required this.teeTcbSvn,
    required this.mrSeam,
    required this.mrSignerSeam,
    required this.seamAttributes,
    required this.tdAttributes,
    required this.xfam,
    required this.mrtd,
    required this.mrConfigId,
    required this.mrOwner,
    required this.mrOwnerConfig,
    required this.rtmr0,
    required this.rtmr1,
    required this.rtmr2,
    required this.rtmr3,
    required this.reportData,
    this.ecdsaSignature,
    this.attestationPublicKey,
    this.certDataType,
    this.certData,
    this.signedHeaderAndBody,
    this.hasQuoteSignature = false,
    this.tdxQuoteSignatureVerified,
    this.qeReportBindingVerified,
    this.qeReportSignatureVerified,
    this.pckCertChainVerified,
    this.certChainSignatureInvalid = false,
    this.rootCaFingerprint,
    this.certChainFingerprints = const <String>[],
    this.qeMrSigner,
    this.qeMrEnclave,
    this.qeIsvProdId,
    this.qeIsvSvn,
    this.qeDebugMode,
    this.cryptoVerificationError,
    this.pckChainCrlInfo,
  });

  /// Returns true when the TD debug bit (bit 0 of the first byte of
  /// `tdAttributes`) is set, or when `tdAttributes` is malformed.
  bool get isDebugMode {
    if (!_tdAttributesPattern.hasMatch(tdAttributes)) {
      return true;
    }
    return (int.parse(tdAttributes.substring(0, 2), radix: 16) & 0x01) != 0;
  }
}

/// Policy evaluation result for a TEE or E2EE attestation report.
class VeniceAttestationPolicyEvaluation {
  final bool passed;
  final List<String> failures;
  final VeniceAttestationTrustLevel trustLevel;
  final bool keyBoundLocally;
  final bool nonceBoundLocally;
  final String nonceBindingMethod;
  final bool tdxQuoteSignatureVerified;
  final bool qeReportBindingVerified;
  final bool pckCertChainVerified;
  final bool measurementsPinnedAndVerified;
  final bool qeIdentityVerified;
  final bool tcbPolicyVerified;

  const VeniceAttestationPolicyEvaluation({
    required this.passed,
    required this.failures,
    this.trustLevel = VeniceAttestationTrustLevel.unverified,
    this.keyBoundLocally = false,
    this.nonceBoundLocally = false,
    this.nonceBindingMethod = 'none',
    this.tdxQuoteSignatureVerified = false,
    this.qeReportBindingVerified = false,
    this.pckCertChainVerified = false,
    this.measurementsPinnedAndVerified = false,
    this.qeIdentityVerified = false,
    this.tcbPolicyVerified = false,
  });
}

/// Full attestation bundle and local policy evaluation result for a model.
class VeniceAttestationResult {
  final bool serverVerified;
  final String nonce;
  final String clientNonce;
  final String attestedModel;
  final String? teeProvider;
  final String? signingKey;
  final String? signingAddress;
  final String? intelQuote;
  final ParsedTdxQuote? parsedTdxQuote;
  final NvidiaPayload? nvidiaPayload;
  final bool nvidiaPayloadInvalid;

  /// Server-reported verification metadata (informational only — never used to
  /// satisfy local attestation policy checks).
  final ServerVerification? serverVerification;

  final bool keyBoundLocally;
  final bool nonceBoundLocally;

  /// `'raw'`, `'sha256'`, or `'none'`.
  final String nonceBindingMethod;
  final bool tdxQuoteSignatureVerified;
  final bool qeReportBindingVerified;
  final bool pckCertChainVerified;
  final bool measurementsPinnedAndVerified;
  final bool qeIdentityVerified;
  final bool tcbPolicyVerified;
  final VeniceAttestationTrustLevel trustLevel;
  final VeniceTofuPinStatus tofuStatus;
  final VeniceEnclaveMeasurements? tofuPinnedMeasurements;
  final VeniceEnclaveMeasurements? tofuObservedMeasurements;

  /// Intel PCS PCK CRL & Root CA CRL revocation check status:
  /// - `true`: both CRLs verified locally and neither leaf nor intermediate cert
  ///   is revoked.
  /// - `false`: a certificate is revoked or CRL verification failed (fail-closed).
  /// - `null`: CRL check was not evaluated (e.g., synthetic test root).
  final bool? intelCrlChecked;
  final bool intelCrlFromCache;
  final DateTime? intelCrlNextUpdate;
  final String? intelCrlCaType;

  final bool policyPassed;
  final List<String> policyFailures;
  final DateTime fetchedAt;

  const VeniceAttestationResult({
    required this.serverVerified,
    required this.nonce,
    required this.clientNonce,
    required this.attestedModel,
    this.teeProvider,
    this.signingKey,
    this.signingAddress,
    this.intelQuote,
    this.parsedTdxQuote,
    this.nvidiaPayload,
    this.nvidiaPayloadInvalid = false,
    this.serverVerification,
    this.keyBoundLocally = false,
    this.nonceBoundLocally = false,
    this.nonceBindingMethod = 'none',
    this.tdxQuoteSignatureVerified = false,
    this.qeReportBindingVerified = false,
    this.pckCertChainVerified = false,
    this.measurementsPinnedAndVerified = false,
    this.qeIdentityVerified = false,
    this.tcbPolicyVerified = false,
    this.trustLevel = VeniceAttestationTrustLevel.unverified,
    this.tofuStatus = VeniceTofuPinStatus.none,
    this.tofuPinnedMeasurements,
    this.tofuObservedMeasurements,
    this.intelCrlChecked,
    this.intelCrlFromCache = false,
    this.intelCrlNextUpdate,
    this.intelCrlCaType,
    this.policyPassed = false,
    this.policyFailures = const <String>[],
    required this.fetchedAt,
  });

  bool get evidencePresent =>
      (intelQuote != null && intelQuote!.isNotEmpty) ||
      nvidiaPayload != null ||
      nvidiaPayloadInvalid;

  VeniceAttestationResult copyWith({
    bool? serverVerified,
    String? nonce,
    String? clientNonce,
    String? attestedModel,
    String? teeProvider,
    String? signingKey,
    String? signingAddress,
    String? intelQuote,
    ParsedTdxQuote? parsedTdxQuote,
    NvidiaPayload? nvidiaPayload,
    bool? nvidiaPayloadInvalid,
    ServerVerification? serverVerification,
    bool? keyBoundLocally,
    bool? nonceBoundLocally,
    String? nonceBindingMethod,
    bool? tdxQuoteSignatureVerified,
    bool? qeReportBindingVerified,
    bool? pckCertChainVerified,
    bool? measurementsPinnedAndVerified,
    bool? qeIdentityVerified,
    bool? tcbPolicyVerified,
    VeniceAttestationTrustLevel? trustLevel,
    VeniceTofuPinStatus? tofuStatus,
    VeniceEnclaveMeasurements? tofuPinnedMeasurements,
    VeniceEnclaveMeasurements? tofuObservedMeasurements,
    bool clearTofuMeasurements = false,
    bool? intelCrlChecked,
    bool? intelCrlFromCache,
    DateTime? intelCrlNextUpdate,
    String? intelCrlCaType,
    bool? policyPassed,
    List<String>? policyFailures,
    DateTime? fetchedAt,
  }) {
    return VeniceAttestationResult(
      serverVerified: serverVerified ?? this.serverVerified,
      nonce: nonce ?? this.nonce,
      clientNonce: clientNonce ?? this.clientNonce,
      attestedModel: attestedModel ?? this.attestedModel,
      teeProvider: teeProvider ?? this.teeProvider,
      signingKey: signingKey ?? this.signingKey,
      signingAddress: signingAddress ?? this.signingAddress,
      intelQuote: intelQuote ?? this.intelQuote,
      parsedTdxQuote: parsedTdxQuote ?? this.parsedTdxQuote,
      nvidiaPayload: nvidiaPayload ?? this.nvidiaPayload,
      nvidiaPayloadInvalid: nvidiaPayloadInvalid ?? this.nvidiaPayloadInvalid,
      serverVerification: serverVerification ?? this.serverVerification,
      keyBoundLocally: keyBoundLocally ?? this.keyBoundLocally,
      nonceBoundLocally: nonceBoundLocally ?? this.nonceBoundLocally,
      nonceBindingMethod: nonceBindingMethod ?? this.nonceBindingMethod,
      tdxQuoteSignatureVerified:
          tdxQuoteSignatureVerified ?? this.tdxQuoteSignatureVerified,
      qeReportBindingVerified:
          qeReportBindingVerified ?? this.qeReportBindingVerified,
      pckCertChainVerified: pckCertChainVerified ?? this.pckCertChainVerified,
      measurementsPinnedAndVerified:
          measurementsPinnedAndVerified ?? this.measurementsPinnedAndVerified,
      qeIdentityVerified: qeIdentityVerified ?? this.qeIdentityVerified,
      tcbPolicyVerified: tcbPolicyVerified ?? this.tcbPolicyVerified,
      trustLevel: trustLevel ?? this.trustLevel,
      tofuStatus: tofuStatus ?? this.tofuStatus,
      tofuPinnedMeasurements: clearTofuMeasurements
          ? null
          : (tofuPinnedMeasurements ?? this.tofuPinnedMeasurements),
      tofuObservedMeasurements: clearTofuMeasurements
          ? null
          : (tofuObservedMeasurements ?? this.tofuObservedMeasurements),
      intelCrlChecked: intelCrlChecked ?? this.intelCrlChecked,
      intelCrlFromCache: intelCrlFromCache ?? this.intelCrlFromCache,
      intelCrlNextUpdate: intelCrlNextUpdate ?? this.intelCrlNextUpdate,
      intelCrlCaType: intelCrlCaType ?? this.intelCrlCaType,
      policyPassed: policyPassed ?? this.policyPassed,
      policyFailures: policyFailures ?? this.policyFailures,
      fetchedAt: fetchedAt ?? this.fetchedAt,
    );
  }
}

/// Cryptographic verification result for a completion's TEE signature.
class VeniceSignatureVerificationResult {
  final String requestId;
  final bool verified;
  final VeniceSignatureStatus status;
  final String? recoveredAddress;
  final String? expectedAddress;
  final String? signedText;
  final String? error;

  /// Whether the signed request/response SHA-256 hashes matched hashes
  /// recomputed locally by the client.
  ///
  /// When `false` on a [verified] result, the enclave's EIP-191 ECDSA
  /// signature over `signedText` cryptographically verified against the
  /// TDX-attested signing address for this `requestId`, but the inner hashes
  /// are provider-reported because Venice's API proxy rewrites the outer
  /// request/SSE envelope before/after forwarding to the upstream TEE.
  final bool hashesVerifiedLocally;

  /// Whether model `reasoning_content` tokens were cryptographically covered
  /// by `/tee/signature` (S16):
  /// - `true`: reasoning tokens were present and covered by the verified hash
  /// - `false`: reasoning tokens were present, but could not be verified as
  ///   covered by `/tee/signature`
  /// - `null`: not applicable (no reasoning tokens present or verification
  ///   did not succeed)
  final bool? reasoningCoveredBySignature;

  final DateTime verifiedAt;

  const VeniceSignatureVerificationResult({
    required this.requestId,
    required this.verified,
    VeniceSignatureStatus? status,
    this.recoveredAddress,
    this.expectedAddress,
    this.signedText,
    this.error,
    bool? hashesVerifiedLocally,
    this.reasoningCoveredBySignature,
    required this.verifiedAt,
  })  : hashesVerifiedLocally = hashesVerifiedLocally ?? verified,
        status = status ??
            (verified
                ? VeniceSignatureStatus.verified
                : VeniceSignatureStatus.failed);

  VeniceSignatureVerificationResult copyWith({
    String? requestId,
    bool? verified,
    VeniceSignatureStatus? status,
    String? recoveredAddress,
    String? expectedAddress,
    String? signedText,
    String? error,
    bool? hashesVerifiedLocally,
    bool? reasoningCoveredBySignature,
    DateTime? verifiedAt,
  }) {
    return VeniceSignatureVerificationResult(
      requestId: requestId ?? this.requestId,
      verified: verified ?? this.verified,
      status: status ?? this.status,
      recoveredAddress: recoveredAddress ?? this.recoveredAddress,
      expectedAddress: expectedAddress ?? this.expectedAddress,
      signedText: signedText ?? this.signedText,
      error: error ?? this.error,
      hashesVerifiedLocally:
          hashesVerifiedLocally ?? this.hashesVerifiedLocally,
      reasoningCoveredBySignature:
          reasoningCoveredBySignature ?? this.reasoningCoveredBySignature,
      verifiedAt: verifiedAt ?? this.verifiedAt,
    );
  }
}

/// Independent verification verdict returned by NVIDIA NRAS v3.
class NvidiaNrasVerificationResult {
  final bool verified;
  final bool? overallResult;
  final bool signatureVerified;
  final bool nonceMatched;
  final String? gpuArch;
  final String? rawSummary;
  final String? error;
  final DateTime checkedAt;

  const NvidiaNrasVerificationResult({
    required this.verified,
    this.overallResult,
    this.signatureVerified = false,
    this.nonceMatched = false,
    this.gpuArch,
    this.rawSummary,
    this.error,
    required this.checkedAt,
  });
}

/// High-level security posture of the active Venice model connection.
enum VeniceSecurityStatus {
  inactive,
  verifying,

  /// Full local cryptographic chain verified (TDX ECDSA + QE report binding +
  /// pinned Intel PCK cert chain + local key & nonce REPORTDATA bindings).
  /// Note: UI differentiates between hardware-attested (code unpinned) and
  /// measurement-pinned verification via [VeniceAttestationResult.measurementsPinnedAndVerified].
  e2eeVerified,

  /// Local key & nonce REPORTDATA bindings and quote structure/ECDSA passed,
  /// but full Intel PCK chain / enclave measurements were not verified locally
  /// (only permitted when strict mode is explicitly disabled).
  e2eeActive,

  /// E2EE response was received, but its response signature has not been
  /// verified (non-strict mode only; never shown as green/verified).
  e2eeUnverifiedResponse,

  teeOnlyPlaintext,
  standardTls,
  failed,
}

/// Immutable snapshot describing the current Venice E2EE/TEE security state.
class VeniceConnectionSecurityState {
  final VeniceSecurityStatus status;
  final String? modelId;
  final VeniceModelCapabilities? modelCapabilities;
  final VeniceAttestationResult? attestation;
  final String? lastRequestId;
  final VeniceSignatureVerificationResult? lastSignatureVerification;
  final VeniceSignatureStatus signatureStatus;
  final NvidiaNrasVerificationResult? nrasResult;
  final int encryptedChunksDecrypted;
  final bool hasPlaintextAssistantHistory;
  final VeniceTofuPinStatus tofuStatus;
  final VeniceEnclaveMeasurements? tofuPinnedMeasurements;
  final VeniceEnclaveMeasurements? tofuObservedMeasurements;
  final bool hasUnverifiedReasoning;
  final String? errorMessage;
  final DateTime updatedAt;

  const VeniceConnectionSecurityState({
    required this.status,
    this.modelId,
    this.modelCapabilities,
    this.attestation,
    this.lastRequestId,
    this.lastSignatureVerification,
    this.signatureStatus = VeniceSignatureStatus.none,
    this.nrasResult,
    this.encryptedChunksDecrypted = 0,
    this.hasPlaintextAssistantHistory = false,
    this.tofuStatus = VeniceTofuPinStatus.none,
    this.tofuPinnedMeasurements,
    this.tofuObservedMeasurements,
    this.hasUnverifiedReasoning = false,
    this.errorMessage,
    required this.updatedAt,
  });

  /// Effective local attestation trust tier for this session.
  VeniceAttestationTrustLevel get trustLevel {
    if (attestation != null) {
      return attestation!.trustLevel;
    }
    return switch (status) {
      VeniceSecurityStatus.e2eeVerified =>
        VeniceAttestationTrustLevel.locallyVerifiedChain,
      VeniceSecurityStatus.e2eeActive =>
        VeniceAttestationTrustLevel.locallyBoundUnchained,
      VeniceSecurityStatus.failed => VeniceAttestationTrustLevel.failed,
      _ => VeniceAttestationTrustLevel.unverified,
    };
  }

  factory VeniceConnectionSecurityState.initial({DateTime? updatedAt}) {
    return VeniceConnectionSecurityState(
      status: VeniceSecurityStatus.inactive,
      updatedAt: updatedAt ?? DateTime.now().toUtc(),
    );
  }

  VeniceConnectionSecurityState copyWith({
    VeniceSecurityStatus? status,
    String? modelId,
    bool clearModelId = false,
    VeniceModelCapabilities? modelCapabilities,
    bool clearModelCapabilities = false,
    VeniceAttestationResult? attestation,
    bool clearAttestation = false,
    String? lastRequestId,
    bool clearLastRequestId = false,
    VeniceSignatureVerificationResult? lastSignatureVerification,
    bool clearLastSignatureVerification = false,
    VeniceSignatureStatus? signatureStatus,
    NvidiaNrasVerificationResult? nrasResult,
    bool clearNrasResult = false,
    int? encryptedChunksDecrypted,
    bool? hasPlaintextAssistantHistory,
    VeniceTofuPinStatus? tofuStatus,
    VeniceEnclaveMeasurements? tofuPinnedMeasurements,
    VeniceEnclaveMeasurements? tofuObservedMeasurements,
    bool clearTofuMeasurements = false,
    bool? hasUnverifiedReasoning,
    String? errorMessage,
    bool clearErrorMessage = false,
    DateTime? updatedAt,
  }) {
    return VeniceConnectionSecurityState(
      status: status ?? this.status,
      modelId: clearModelId ? null : (modelId ?? this.modelId),
      modelCapabilities: clearModelCapabilities
          ? null
          : (modelCapabilities ?? this.modelCapabilities),
      attestation: clearAttestation ? null : (attestation ?? this.attestation),
      lastRequestId:
          clearLastRequestId ? null : (lastRequestId ?? this.lastRequestId),
      lastSignatureVerification: clearLastSignatureVerification
          ? null
          : (lastSignatureVerification ?? this.lastSignatureVerification),
      signatureStatus: signatureStatus ?? this.signatureStatus,
      nrasResult: clearNrasResult ? null : (nrasResult ?? this.nrasResult),
      encryptedChunksDecrypted:
          encryptedChunksDecrypted ?? this.encryptedChunksDecrypted,
      hasPlaintextAssistantHistory:
          hasPlaintextAssistantHistory ?? this.hasPlaintextAssistantHistory,
      tofuStatus: tofuStatus ?? this.tofuStatus,
      tofuPinnedMeasurements: clearTofuMeasurements
          ? null
          : (tofuPinnedMeasurements ?? this.tofuPinnedMeasurements),
      tofuObservedMeasurements: clearTofuMeasurements
          ? null
          : (tofuObservedMeasurements ?? this.tofuObservedMeasurements),
      hasUnverifiedReasoning:
          hasUnverifiedReasoning ?? this.hasUnverifiedReasoning,
      errorMessage:
          clearErrorMessage ? null : (errorMessage ?? this.errorMessage),
      updatedAt: updatedAt ?? this.updatedAt,
    );
  }
}

/// Fail-closed exception thrown when Venice E2EE or TEE security checks fail.
class VeniceE2eeSecurityException implements Exception {
  final String code;
  final String message;

  const VeniceE2eeSecurityException(this.code, this.message);

  @override
  String toString() => 'VeniceE2eeSecurityException [$code]: $message';
}

Map<String, dynamic> _asStringMap(Object? value) {
  if (value is Map<String, dynamic>) {
    return value;
  }
  if (value is Map<dynamic, dynamic>) {
    return value.map(
      (dynamic key, dynamic val) => MapEntry<String, dynamic>(key.toString(), val),
    );
  }
  return const <String, dynamic>{};
}

Map<String, dynamic>? _asNullableStringMap(Object? value) {
  if (value is Map<dynamic, dynamic>) {
    return _asStringMap(value);
  }
  return null;
}

String? _nonEmptyString(Object? value) {
  if (value == null) return null;
  final str = value.toString();
  return str.isEmpty ? null : str;
}

int? _asNullableInt(Object? value) {
  if (value == null) return null;
  if (value is int) return value;
  if (value is num) return value.toInt();
  return int.tryParse(value.toString());
}
