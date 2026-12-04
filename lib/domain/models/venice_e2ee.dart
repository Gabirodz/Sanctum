/// Models for Venice AI End-to-End Encryption (E2EE) and Trusted Execution
/// Environment (TEE) remote attestation, response signature verification, and
/// NVIDIA Remote Attestation Service (NRAS) GPU verification.
library;

import 'dart:typed_data';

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

  /// EIP-191 signature recovered the exact attested enclave signing address
  /// and matched the expected response text/hash pair.
  verified,

  /// Cryptographic mismatch, malformed signature, or signer-address mismatch.
  failed,

  /// Transient network / HTTP error while fetching `/tee/signature`.
  error,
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

  /// Human-readable error from local quote cryptographic verification, if any.
  final String? cryptoVerificationError;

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
    this.cryptoVerificationError,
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
  final VeniceAttestationTrustLevel trustLevel;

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
    this.trustLevel = VeniceAttestationTrustLevel.unverified,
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
    VeniceAttestationTrustLevel? trustLevel,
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
      trustLevel: trustLevel ?? this.trustLevel,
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
  final DateTime verifiedAt;

  const VeniceSignatureVerificationResult({
    required this.requestId,
    required this.verified,
    VeniceSignatureStatus? status,
    this.recoveredAddress,
    this.expectedAddress,
    this.signedText,
    this.error,
    required this.verifiedAt,
  }) : status = status ??
            (verified
                ? VeniceSignatureStatus.verified
                : VeniceSignatureStatus.failed);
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
  e2eeVerified,

  /// Local key & nonce REPORTDATA bindings and quote structure/ECDSA passed,
  /// but full Intel PCK chain / enclave measurements were not verified locally.
  e2eeActive,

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
