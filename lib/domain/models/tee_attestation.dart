import 'dart:typed_data';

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
  bool get isDebugMode => hasDebugAttributes(tdAttributes);

  /// Treats malformed TDX attributes as debug mode.
  static bool hasDebugAttributes(String tdAttributes) {
    if (!_tdAttributesPattern.hasMatch(tdAttributes)) {
      return true;
    }
    return (int.parse(tdAttributes.substring(0, 2), radix: 16) & 0x01) != 0;
  }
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
              item.map((key, value) => MapEntry(key.toString(), value)),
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
