import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:dio/dio.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';
import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';

/// Venice AI TEE remote attestation, Intel TDX quote parsing & local
/// cryptographic verification, strict E2EE attestation policy evaluation,
/// response signature verification, and NVIDIA NRAS JWKS-verified GPU
/// attestation.
class VeniceTeeService {
  const VeniceTeeService();

  static const String nrasAttestUrl =
      'https://nras.attestation.nvidia.com/v3/attest/gpu';
  static const String nrasJwksUrl =
      'https://nras.attestation.nvidia.com/.well-known/jwks.json';

  /// Official Intel SGX Provisioning Certification Root CA
  /// (`CN=Intel SGX Root CA`, valid 2018–2049) DER SHA-256 fingerprint.
  static const String intelSgxRootCaSha256Fingerprint =
      '44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3';

  /// Uncompressed P-256 public key (`0x04 || X || Y`) of the official Intel SGX
  /// Root CA. Used when a DCAP PCK chain includes Leaf + Intermediate CA
  /// without bundling the self-signed Root CA certificate.
  static const String intelSgxRootCaPublicKeyHex =
      '040ba9c4c0c0c86193a3fe23d6b02cda10a8bbd4e88e48b4458561a36e705525f5'
      '67918e2edc88e40d860bd0cc4ee26aacc988e505a953558c453f6b0904ae7394';

  static const Set<String> defaultTrustedIntelRootFingerprints = <String>{
    intelSgxRootCaSha256Fingerprint,
  };

  /// Official Intel PCS TDX Quoting Enclave (`TD_QE`) `MRSIGNER`
  /// fetched from `https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity`.
  static const String intelTdxQeMrSigner =
      VeniceAttestationPinPolicy.intelTdxQeMrSigner;

  /// Official Intel PCS TDX Quoting Enclave (`TD_QE`) `ISVPRODID`.
  static const int intelTdxQeIsvProdId =
      VeniceAttestationPinPolicy.intelTdxQeIsvProdId;

  /// Minimum accepted Intel `TD_QE` `ISVSVN` (rejects uninitialized 0 while
  /// remaining compatible with older production TDX hosts).
  static const int intelTdxQeMinIsvSvn =
      VeniceAttestationPinPolicy.intelTdxQeMinIsvSvn;

  /// Latest UpToDate Intel PCS `TD_QE` `ISVSVN` as of 2026-12-06.
  static const int intelTdxQeLatestIsvSvn =
      VeniceAttestationPinPolicy.intelTdxQeLatestIsvSvn;

  static const String _expectedReportDataZeroPaddingHex =
      '000000000000000000000000';

  /// Honest scope disclosure when local key & nonce bindings passed without
  /// full local Intel PCK certificate chain / enclave measurement pinning
  /// (non-strict mode only).
  static const String unchainedAttestationScopeNote =
      'Local key & nonce checks passed — full Intel PCK chain and enclave code identity (MRTD/RTMR) are NOT verified locally.';

  /// Honest scope disclosure when the full local TDX quote + QE report + Intel
  /// PCK certificate chain verified locally WITHOUT pinned MRTD/RTMR values.
  static const String verifiedChainAttestationScopeNote =
      'Genuine Intel TDX hardware and PCK certificate chain verified locally, but Venice enclave code identity (MRTD/RTMR) and online Intel TCB/CRL collateral are NOT pinned.';

  /// Scope disclosure when BOTH the Intel PCK chain AND configured MRTD/RTMR
  /// measurement pins verified locally.
  static const String pinnedMeasurementsAttestationScopeNote =
      'Intel TDX hardware, PCK certificate chain, pinned enclave measurements (MRTD/RTMR), signing key, and client nonce verified locally.';

  static const String expectedNrasIssuer = 'https://nras.attestation.nvidia.com';

  static const int tdxTeeType = 0x81;
  static const int _tdxAttestationKeyTypeEcdsaP256 = 2;
  static const int _tdxCertDataTypePckCertChain = 5;
  static const int _tdxCertDataTypeQeReport = 6;
  static const int _tdxQuoteHeaderBytes = 48;
  static const int _tdxV5BodyDescriptorBytes = 6;
  static const int _tdxSignatureLengthBytes = 4;
  // Signature data: ECDSA signature (64), attestation key (64), then
  // certification data type (u16) and certification data size (u32).
  static const int _tdxCertificationDataTypeOffset = 128;
  static const int _tdxCertificationDataSizeOffset = 130;
  static const int _tdxCertificationDataOffset = 134;
  static const int _tdReportV10Bytes = 584;
  static const int _qeReportBytes = 384;
  static const int _qeAttributesOffset = 48;
  static const int _qeMrEnclaveOffset = 64;
  static const int _qeMrSignerOffset = 128;
  static const int _qeIsvProdIdOffset = 256;
  static const int _qeIsvSvnOffset = 258;
  static const int _qeReportDataOffset = 320;
  static const int _qeReportSignatureBytes = 64;
  static const int _sgxAttributesDebugFlag = 0x02;
  // Quote v5 body types: 2 = TDX 1.0 TD report (584 bytes),
  // 3 = TDX 1.5 TD report (648 bytes).
  static const Map<int, int> _tdxV5BodyBytes = <int, int>{
    2: _tdReportV10Bytes,
    3: 648,
  };
  static const int _tdAttributesDebug = 0x01;

  static const String _oidEcPublicKey = '1.2.840.10045.2.1';
  static const String _oidPrime256v1 = '1.2.840.10045.3.1.7';
  static const String _oidSecp384r1 = '1.3.132.0.34';
  static const String _oidEcdsaWithSha256 = '1.2.840.10045.4.3.2';
  static const String _oidEcdsaWithSha384 = '1.2.840.10045.4.3.3';
  static const String _oidRsaEncryption = '1.2.840.113549.1.1.1';
  static const String _oidSha256WithRsa = '1.2.840.113549.1.1.11';
  static const String _oidExtKeyUsage = '2.5.29.15';
  static const String _oidExtBasicConstraints = '2.5.29.19';

  static final RegExp _tdAttributesPattern = RegExp(r'^[0-9a-fA-F]{16}$');
  static final RegExp _hexOnlyPattern = RegExp(r'^[0-9a-fA-F]+$');
  static final RegExp _pemCertPattern = RegExp(
    r'-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----',
  );

  /// Checks whether TDX debug mode is enabled in [tdAttributes].
  /// Malformed attributes are fail-closed and treated as debug mode.
  static bool isTdDebugMode(String tdAttributes) {
    if (!_tdAttributesPattern.hasMatch(tdAttributes)) {
      return true;
    }
    return (int.parse(tdAttributes.substring(0, 2), radix: 16) &
            _tdAttributesDebug) !=
        0;
  }

  /// Verifies that TDX `REPORTDATA` bytes `20..32` (hex chars `40..64`) are all
  /// zeros, matching Venice's `[address(20) | zeros(12) | nonce(32)]` layout
  /// (T-6).
  static bool hasZeroReportDataPadding(String reportDataHex) {
    final normalized = _normalizeHex(reportDataHex);
    if (normalized.length < 64) return false;
    return normalized.substring(40, 64) == _expectedReportDataZeroPaddingHex;
  }

  static VeniceAttestationPinPolicy _resolveEffectivePinPolicy({
    required VeniceAttestationPinPolicy pinPolicy,
    required bool usingDefaultIntelRoot,
    required bool requireVerifiedChain,
    required ParsedTdxQuote parsedTdxQuote,
  }) {
    if (usingDefaultIntelRoot &&
        !pinPolicy.hasQeIdentityPolicy &&
        (requireVerifiedChain ||
            parsedTdxQuote.certDataType == _tdxCertDataTypeQeReport)) {
      return pinPolicy.withDefaultIntelQe();
    }
    return pinPolicy;
  }

  /// Parses an Intel TDX quote (version 4, or version 5 with a TDX 1.0 or 1.5
  /// TD report) from either hexadecimal or base64 encoding, and locally
  /// verifies any embedded ECDSA P-256 quote signature, QE report binding,
  /// QE report signature, and X.509 PCK certificate chain.
  ///
  /// Returns `null` unless the input decodes to exactly one structurally
  /// well-formed TDX quote (optionally followed only by trailing zero bytes).
  static ParsedTdxQuote? parseTdxQuote(
    String quoteData, {
    Set<String>? trustedRootFingerprints,
    DateTime? verificationTime,
  }) {
    final quote = _decodeQuoteBytes(quoteData);
    if (quote == null || quote.length < _tdxQuoteHeaderBytes) {
      return null;
    }

    final view = ByteData.sublistView(quote);
    final version = view.getUint16(0, Endian.little);
    final attestationKeyType = view.getUint16(2, Endian.little);
    final teeType = view.getUint32(4, Endian.little);
    if (teeType != tdxTeeType) {
      return null;
    }

    var bodyOffset = _tdxQuoteHeaderBytes;
    var bodyLength = _tdReportV10Bytes;
    if (version == 5) {
      bodyOffset = _tdxQuoteHeaderBytes + _tdxV5BodyDescriptorBytes;
      if (quote.length < bodyOffset) {
        return null;
      }
      final bodyType = view.getUint16(_tdxQuoteHeaderBytes, Endian.little);
      bodyLength = view.getUint32(_tdxQuoteHeaderBytes + 2, Endian.little);
      if (bodyLength != _tdxV5BodyBytes[bodyType]) {
        return null;
      }
    } else if (version != 4) {
      return null;
    }

    final signatureLengthOffset = bodyOffset + bodyLength;
    if (quote.length < signatureLengthOffset + _tdxSignatureLengthBytes) {
      return null;
    }
    final signatureLength =
        view.getUint32(signatureLengthOffset, Endian.little);
    final signatureOffset = signatureLengthOffset + _tdxSignatureLengthBytes;
    final quoteEnd = signatureOffset + signatureLength;
    if (signatureLength < _tdxCertificationDataOffset ||
        quote.length < quoteEnd) {
      return null;
    }

    final certDataType = view.getUint16(
      signatureOffset + _tdxCertificationDataTypeOffset,
      Endian.little,
    );
    final certificationDataSize = view.getUint32(
      signatureOffset + _tdxCertificationDataSizeOffset,
      Endian.little,
    );
    if (certificationDataSize !=
        signatureLength - _tdxCertificationDataOffset) {
      return null;
    }

    // Some quote providers return the quote in a zero-padded buffer; reject any
    // non-zero trailing data.
    for (var i = quoteEnd; i < quote.length; i++) {
      if (quote[i] != 0) {
        return null;
      }
    }

    final signedHeaderAndBody = Uint8List.fromList(
      quote.sublist(0, signatureLengthOffset),
    );
    final ecdsaSigBytes = Uint8List.fromList(
      quote.sublist(signatureOffset, signatureOffset + 64),
    );
    final attPubKeyBytes = Uint8List.fromList(
      quote.sublist(signatureOffset + 64, signatureOffset + 128),
    );
    final certDataBytes = Uint8List.fromList(
      quote.sublist(
        signatureOffset + _tdxCertificationDataOffset,
        signatureOffset + _tdxCertificationDataOffset + certificationDataSize,
      ),
    );

    final hasQuoteSignature = ecdsaSigBytes.any((b) => b != 0) &&
        attPubKeyBytes.any((b) => b != 0);

    bool tdxQuoteSignatureVerified = false;
    bool qeReportBindingVerified = false;
    bool qeReportSignatureVerified = false;
    bool pckCertChainVerified = false;
    var certChainSignatureInvalid = false;
    String? rootCaFingerprint;
    var certChainFingerprints = const <String>[];
    String? qeMrSigner;
    String? qeMrEnclave;
    int? qeIsvProdId;
    int? qeIsvSvn;
    bool? qeDebugMode;
    String? cryptoError;

    // 1. Local ECDSA P-256 verification of the TDX quote signature (fail-closed
    //    if missing or all-zero).
    if (!hasQuoteSignature) {
      tdxQuoteSignatureVerified = false;
      cryptoError =
          'TDX quote is missing an ECDSA P-256 signature or attestation public key.';
    } else if (attestationKeyType != _tdxAttestationKeyTypeEcdsaP256) {
      tdxQuoteSignatureVerified = false;
      cryptoError =
          'Unsupported TDX attestation key type $attestationKeyType (expected ECDSA P-256 type 2).';
    } else {
      final sigValid = VeniceE2eeCrypto.verifyEcdsaP256RawSignature(
        message: signedHeaderAndBody,
        signature64: ecdsaSigBytes,
        publicKey64Or65: attPubKeyBytes,
      );
      tdxQuoteSignatureVerified = sigValid;
      if (!sigValid) {
        cryptoError =
            'TDX quote ECDSA P-256 signature verification failed over quote header and TD report body.';
      }
    }

    // 2. Local QE Report binding & PCK certificate chain verification:
    //    certDataType == 6 (Intel DCAP QE Report Certification Data) is
    //    required for a verified chain.
    IntelPckChainCrlInfo? pckChainCrlInfo;
    if (certDataType == _tdxCertDataTypeQeReport) {
      final qeResult = _verifyQeReportCertData(
        certDataBytes: certDataBytes,
        attestationPublicKey64: attPubKeyBytes,
        trustedRootFingerprints: trustedRootFingerprints,
        now: (verificationTime ?? DateTime.now()).toUtc(),
      );
      qeReportBindingVerified = qeResult.qeReportBindingVerified;
      qeReportSignatureVerified = qeResult.qeReportSignatureVerified;
      pckCertChainVerified = qeResult.pckCertChainVerified;
      certChainSignatureInvalid = qeResult.certChainSignatureInvalid;
      rootCaFingerprint = qeResult.rootCaFingerprint;
      certChainFingerprints = qeResult.certChainFingerprints;
      qeMrSigner = qeResult.qeMrSigner;
      qeMrEnclave = qeResult.qeMrEnclave;
      qeIsvProdId = qeResult.qeIsvProdId;
      qeIsvSvn = qeResult.qeIsvSvn;
      qeDebugMode = qeResult.qeDebugMode;
      pckChainCrlInfo = qeResult.pckChainCrlInfo;
      cryptoError ??= qeResult.error;
    } else {
      cryptoError ??=
          'TDX quote certification data type $certDataType does not contain a QE report and PCK certificate chain (expected type 6).';
    }

    String readHex(int offset, int length) {
      return VeniceE2eeCrypto.bytesToHex(
        quote.sublist(bodyOffset + offset, bodyOffset + offset + length),
      );
    }

    return ParsedTdxQuote(
      version: version,
      attestationKeyType: attestationKeyType,
      teeType: teeType,
      teeTcbSvn: readHex(0, 16),
      mrSeam: readHex(16, 48),
      mrSignerSeam: readHex(64, 48),
      seamAttributes: readHex(112, 8),
      tdAttributes: readHex(120, 8),
      xfam: readHex(128, 8),
      mrtd: readHex(136, 48),
      mrConfigId: readHex(184, 48),
      mrOwner: readHex(232, 48),
      mrOwnerConfig: readHex(280, 48),
      rtmr0: readHex(328, 48),
      rtmr1: readHex(376, 48),
      rtmr2: readHex(424, 48),
      rtmr3: readHex(472, 48),
      reportData: readHex(520, 64),
      ecdsaSignature: VeniceE2eeCrypto.bytesToHex(ecdsaSigBytes),
      attestationPublicKey: VeniceE2eeCrypto.bytesToHex(attPubKeyBytes),
      certDataType: certDataType,
      certData: certDataBytes,
      signedHeaderAndBody: signedHeaderAndBody,
      hasQuoteSignature: hasQuoteSignature,
      tdxQuoteSignatureVerified: tdxQuoteSignatureVerified,
      qeReportBindingVerified: qeReportBindingVerified,
      qeReportSignatureVerified: qeReportSignatureVerified,
      pckCertChainVerified: pckCertChainVerified,
      certChainSignatureInvalid: certChainSignatureInvalid,
      rootCaFingerprint: rootCaFingerprint,
      certChainFingerprints: certChainFingerprints,
      qeMrSigner: qeMrSigner,
      qeMrEnclave: qeMrEnclave,
      qeIsvProdId: qeIsvProdId,
      qeIsvSvn: qeIsvSvn,
      qeDebugMode: qeDebugMode,
      cryptoVerificationError: cryptoError,
      pckChainCrlInfo: pckChainCrlInfo,
    );
  }

  /// Evaluates strict local E2EE attestation policy rules.
  ///
  /// `server_verification` and `serverVerified` are treated as informational
  /// only and NEVER substitute for local checks:
  /// - Local TDX quote parse (v4/v5, `teeType == 0x81`, non-debug)
  /// - Local signing-key binding in `REPORTDATA[0..20]`
  /// - Local client-nonce binding in `REPORTDATA[32..64]` (`raw` or `sha256`)
  /// - Exact model match & echoed client nonce
  /// - When [requireVerifiedChain] is `true` (default — fail-closed strict
  ///   mode): requires full `locallyVerifiedChain`: present & valid quote
  ///   ECDSA P-256 signature, `certDataType == 6`, valid QE report binding &
  ///   signature, non-debug QE report, X.509 PCK chain verified to the pinned
  ///   Intel root with valid basicConstraints/keyUsage and validity period.
  /// - Optional [pinPolicy] checks for MRTD/RTMR allowlists, QE identity
  ///   (MRSIGNER / ISVPRODID / ISVSVN), minimum TDX TEE TCB SVN, and local
  ///   revocation fingerprints.
  static VeniceAttestationPolicyEvaluation evaluateE2eeAttestationPolicy(
    VeniceAttestationResult attestation,
    String expectedModelId, {
    Set<String>? trustedRootFingerprints,
    DateTime? verificationTime,
    bool requireVerifiedChain = true,
    VeniceAttestationPinPolicy pinPolicy = VeniceAttestationPinPolicy.unpinned,
  }) {
    final hasIntelQuote =
        attestation.intelQuote != null && attestation.intelQuote!.isNotEmpty;
    final parsedTdxQuote =
        (trustedRootFingerprints != null || verificationTime != null) &&
                hasIntelQuote
            ? parseTdxQuote(
                attestation.intelQuote!,
                trustedRootFingerprints: trustedRootFingerprints,
                verificationTime: verificationTime,
              )
            : attestation.parsedTdxQuote;

    return _evaluateE2eeAttestationPolicyInternal(
      attestation,
      expectedModelId,
      parsedTdxQuote: parsedTdxQuote,
      usingDefaultIntelRoot: trustedRootFingerprints == null,
      requireVerifiedChain: requireVerifiedChain,
      pinPolicy: pinPolicy,
    );
  }

  static VeniceAttestationPolicyEvaluation _evaluateE2eeAttestationPolicyInternal(
    VeniceAttestationResult attestation,
    String expectedModelId, {
    required ParsedTdxQuote? parsedTdxQuote,
    required bool usingDefaultIntelRoot,
    required bool requireVerifiedChain,
    required VeniceAttestationPinPolicy pinPolicy,
  }) {
    final failures = <String>[];
    final hasIntelQuote =
        attestation.intelQuote != null && attestation.intelQuote!.isNotEmpty;

    final signingKey = attestation.signingKey;
    final derivedSigningAddress =
        (signingKey != null && signingKey.isNotEmpty)
            ? VeniceE2eeCrypto.deriveSigningAddressFromKey(signingKey)
            : null;

    // 1. Structural response checks (nonce echo, NVIDIA JSON validity).
    //    NOTE: server_verification / serverVerified are informational only.
    failures.addAll(_evaluateAttestationResponse(attestation));

    // 2. Evidence must be present.
    if (!attestation.evidencePresent) {
      failures.add('No attestation evidence was returned for this model.');
    }

    // 3. Attested model must exactly match requested model.
    if (attestation.attestedModel != expectedModelId) {
      failures.add(
        'Attested model ${attestation.attestedModel} does not match requested model $expectedModelId.',
      );
    }

    // 4. Signing public key must be present and a valid uncompressed secp256k1 point.
    if (signingKey == null || signingKey.isEmpty) {
      failures.add('Attestation did not include a signing public key.');
    } else if (derivedSigningAddress == null) {
      failures.add(
        'Attestation signing public key is not a valid uncompressed secp256k1 key.',
      );
    }

    // 5. Intel TDX quote must be present and locally parseable.
    if (!hasIntelQuote) {
      failures.add('Attestation did not include an Intel TDX quote.');
    }

    var keyBoundLocally = false;
    var nonceBindingMethod = 'none';
    var nonceBoundLocally = false;
    var tdxQuoteSignatureVerified = false;
    var qeReportBindingVerified = false;
    var qeReportSignatureVerified = false;
    var pckCertChainVerified = false;
    var measurementsPinnedAndVerified = false;
    var qeIdentityVerified = false;
    var tcbPolicyVerified = false;

    if (parsedTdxQuote == null) {
      failures.add('Intel TDX quote could not be parsed client-side.');
    } else {
      // 6. TDX quote TEE type must be 0x81 and debug mode must be disabled.
      if (parsedTdxQuote.teeType != tdxTeeType) {
        failures.add(
          'Unexpected TEE type in attestation quote: expected 0x${tdxTeeType.toRadixString(16)}, got 0x${parsedTdxQuote.teeType.toRadixString(16)}.',
        );
      }
      if (isTdDebugMode(parsedTdxQuote.tdAttributes)) {
        failures.add(
          'TDX attestation indicates debug mode, which provides no confidentiality guarantees.',
        );
      }

      // 7. Local signing-key binding in TDX REPORTDATA[0..20] and zero padding
      //    in REPORTDATA[20..32] (T-6: [address(20) | zeros(12) | nonce(32)]).
      if (signingKey != null &&
          signingKey.isNotEmpty &&
          derivedSigningAddress != null) {
        if (parsedTdxQuote.reportData.isEmpty) {
          failures.add(
            'TDX REPORTDATA was not available for local signing-key binding verification.',
          );
        } else {
          final addressMatched = VeniceE2eeCrypto.verifyKeyBinding(
            signingKey,
            parsedTdxQuote.reportData,
          );
          final paddingZeroed = hasZeroReportDataPadding(
            parsedTdxQuote.reportData,
          );
          keyBoundLocally = addressMatched && paddingZeroed;
          if (!addressMatched) {
            failures.add(
              'Signing public key does not match the TDX REPORTDATA[0..20] binding in the attestation quote.',
            );
          } else if (!paddingZeroed) {
            failures.add(
              'TDX REPORTDATA[20..32] padding bytes are non-zero (expected [address(20) | zeros(12) | nonce(32)]).',
            );
          }
        }
      }

      // 8. Local client-nonce binding in TDX REPORTDATA[32..64].
      if (attestation.clientNonce.isNotEmpty &&
          parsedTdxQuote.reportData.isNotEmpty) {
        nonceBindingMethod = VeniceE2eeCrypto.verifyNonceBindingMethod(
          attestation.clientNonce,
          parsedTdxQuote.reportData,
        );
        nonceBoundLocally = nonceBindingMethod != 'none';
      }
      if (!nonceBoundLocally) {
        failures.add(
          'Client nonce is not locally bound in TDX REPORTDATA[32..64] (checked raw 32-byte and SHA-256 bindings).',
        );
      }

      // 9. Local cryptographic quote / QE / cert-chain checks.
      tdxQuoteSignatureVerified =
          parsedTdxQuote.hasQuoteSignature &&
          parsedTdxQuote.tdxQuoteSignatureVerified == true;
      qeReportBindingVerified = parsedTdxQuote.qeReportBindingVerified == true;
      qeReportSignatureVerified =
          parsedTdxQuote.qeReportSignatureVerified == true;
      pckCertChainVerified = parsedTdxQuote.pckCertChainVerified == true;

      _evaluateQuoteCryptoChecks(
        parsedTdxQuote: parsedTdxQuote,
        requireVerifiedChain: requireVerifiedChain,
        failures: failures,
      );

      // 10. Measurement pinning, Intel TD_QE identity (S6), and TCB policy checks.
      final effectivePinPolicy = _resolveEffectivePinPolicy(
        pinPolicy: pinPolicy,
        usingDefaultIntelRoot: usingDefaultIntelRoot,
        requireVerifiedChain: requireVerifiedChain,
        parsedTdxQuote: parsedTdxQuote,
      );
      final pinEval = _evaluatePinPolicy(
        parsedTdxQuote: parsedTdxQuote,
        expectedModelId: expectedModelId,
        pinPolicy: effectivePinPolicy,
        failures: failures,
      );
      measurementsPinnedAndVerified = pinEval.measurementsPinnedAndVerified;
      qeIdentityVerified = pinEval.qeIdentityVerified;
      tcbPolicyVerified = pinEval.tcbPolicyVerified;
    }

    // 11. Reported signing_address (if provided) must match derived address.
    if (attestation.signingAddress != null &&
        attestation.signingAddress!.isNotEmpty &&
        derivedSigningAddress != null) {
      final reportedAddress = _normalizeHex(attestation.signingAddress!);
      if (reportedAddress != derivedSigningAddress) {
        failures.add(
          'Reported signing address does not match the address derived from the attested signing public key.',
        );
      }
    }

    final hasFullChain = tdxQuoteSignatureVerified &&
        parsedTdxQuote?.certDataType == _tdxCertDataTypeQeReport &&
        qeReportBindingVerified &&
        qeReportSignatureVerified &&
        pckCertChainVerified;

    if (requireVerifiedChain && !hasFullChain && failures.isEmpty) {
      failures.add(
        'Strict E2EE mode requires a locally verified Intel PCK certificate chain (locallyVerifiedChain).',
      );
    }

    final passed = failures.isEmpty;
    final trustLevel = !passed
        ? VeniceAttestationTrustLevel.failed
        : hasFullChain
            ? VeniceAttestationTrustLevel.locallyVerifiedChain
            : VeniceAttestationTrustLevel.locallyBoundUnchained;

    return VeniceAttestationPolicyEvaluation(
      passed: passed,
      failures: List<String>.unmodifiable(failures),
      trustLevel: trustLevel,
      keyBoundLocally: keyBoundLocally,
      nonceBoundLocally: nonceBoundLocally,
      nonceBindingMethod: nonceBindingMethod,
      tdxQuoteSignatureVerified: tdxQuoteSignatureVerified,
      qeReportBindingVerified: qeReportBindingVerified,
      pckCertChainVerified: pckCertChainVerified,
      measurementsPinnedAndVerified: measurementsPinnedAndVerified,
      qeIdentityVerified: qeIdentityVerified,
      tcbPolicyVerified: tcbPolicyVerified,
    );
  }

  /// Evaluates local attestation policy for non-E2EE TEE-only models (does not
  /// require an enclave E2EE encryption/signing key).
  static VeniceAttestationPolicyEvaluation evaluateTeeAttestationPolicy(
    VeniceAttestationResult attestation,
    String expectedModelId, {
    Set<String>? trustedRootFingerprints,
    DateTime? verificationTime,
    bool requireVerifiedChain = true,
    VeniceAttestationPinPolicy pinPolicy = VeniceAttestationPinPolicy.unpinned,
  }) {
    final hasIntelQuote =
        attestation.intelQuote != null && attestation.intelQuote!.isNotEmpty;
    final parsedTdxQuote =
        (trustedRootFingerprints != null || verificationTime != null) &&
                hasIntelQuote
            ? parseTdxQuote(
                attestation.intelQuote!,
                trustedRootFingerprints: trustedRootFingerprints,
                verificationTime: verificationTime,
              )
            : attestation.parsedTdxQuote;

    return _evaluateTeeAttestationPolicyInternal(
      attestation,
      expectedModelId,
      parsedTdxQuote: parsedTdxQuote,
      usingDefaultIntelRoot: trustedRootFingerprints == null,
      requireVerifiedChain: requireVerifiedChain,
      pinPolicy: pinPolicy,
    );
  }

  static VeniceAttestationPolicyEvaluation _evaluateTeeAttestationPolicyInternal(
    VeniceAttestationResult attestation,
    String expectedModelId, {
    required ParsedTdxQuote? parsedTdxQuote,
    required bool usingDefaultIntelRoot,
    required bool requireVerifiedChain,
    required VeniceAttestationPinPolicy pinPolicy,
  }) {
    final failures = <String>[];
    final hasIntelQuote =
        attestation.intelQuote != null && attestation.intelQuote!.isNotEmpty;

    failures.addAll(_evaluateAttestationResponse(attestation));

    if (!attestation.evidencePresent) {
      failures.add('No attestation evidence was returned for this model.');
    }

    if (attestation.attestedModel != expectedModelId) {
      failures.add(
        'Attested model ${attestation.attestedModel} does not match requested model $expectedModelId.',
      );
    }

    if (!hasIntelQuote) {
      failures.add('Attestation did not include an Intel TDX quote.');
    }

    var nonceBindingMethod = 'none';
    var nonceBoundLocally = false;
    var tdxQuoteSignatureVerified = false;
    var qeReportBindingVerified = false;
    var qeReportSignatureVerified = false;
    var pckCertChainVerified = false;
    var measurementsPinnedAndVerified = false;
    var qeIdentityVerified = false;
    var tcbPolicyVerified = false;

    if (parsedTdxQuote == null) {
      failures.add('Intel TDX quote could not be parsed client-side.');
    } else {
      if (parsedTdxQuote.teeType != tdxTeeType) {
        failures.add(
          'Unexpected TEE type in attestation quote: expected 0x${tdxTeeType.toRadixString(16)}, got 0x${parsedTdxQuote.teeType.toRadixString(16)}.',
        );
      }
      if (isTdDebugMode(parsedTdxQuote.tdAttributes)) {
        failures.add(
          'TDX attestation indicates debug mode, which provides no confidentiality guarantees.',
        );
      }
      if (attestation.clientNonce.isNotEmpty &&
          parsedTdxQuote.reportData.isNotEmpty) {
        nonceBindingMethod = VeniceE2eeCrypto.verifyNonceBindingMethod(
          attestation.clientNonce,
          parsedTdxQuote.reportData,
        );
        nonceBoundLocally = nonceBindingMethod != 'none';
      }
      if (!nonceBoundLocally) {
        failures.add(
          'Client nonce is not locally bound in TDX REPORTDATA[32..64].',
        );
      }

      tdxQuoteSignatureVerified =
          parsedTdxQuote.hasQuoteSignature &&
          parsedTdxQuote.tdxQuoteSignatureVerified == true;
      qeReportBindingVerified = parsedTdxQuote.qeReportBindingVerified == true;
      qeReportSignatureVerified =
          parsedTdxQuote.qeReportSignatureVerified == true;
      pckCertChainVerified = parsedTdxQuote.pckCertChainVerified == true;

      _evaluateQuoteCryptoChecks(
        parsedTdxQuote: parsedTdxQuote,
        requireVerifiedChain: requireVerifiedChain,
        failures: failures,
      );

      final effectivePinPolicy = _resolveEffectivePinPolicy(
        pinPolicy: pinPolicy,
        usingDefaultIntelRoot: usingDefaultIntelRoot,
        requireVerifiedChain: requireVerifiedChain,
        parsedTdxQuote: parsedTdxQuote,
      );
      final pinEval = _evaluatePinPolicy(
        parsedTdxQuote: parsedTdxQuote,
        expectedModelId: expectedModelId,
        pinPolicy: effectivePinPolicy,
        failures: failures,
      );
      measurementsPinnedAndVerified = pinEval.measurementsPinnedAndVerified;
      qeIdentityVerified = pinEval.qeIdentityVerified;
      tcbPolicyVerified = pinEval.tcbPolicyVerified;
    }

    final hasFullChain = tdxQuoteSignatureVerified &&
        parsedTdxQuote?.certDataType == _tdxCertDataTypeQeReport &&
        qeReportBindingVerified &&
        qeReportSignatureVerified &&
        pckCertChainVerified;

    if (requireVerifiedChain && !hasFullChain && failures.isEmpty) {
      failures.add(
        'Strict attestation mode requires a locally verified Intel PCK certificate chain (locallyVerifiedChain).',
      );
    }

    final passed = failures.isEmpty;
    final trustLevel = !passed
        ? VeniceAttestationTrustLevel.failed
        : hasFullChain
            ? VeniceAttestationTrustLevel.locallyVerifiedChain
            : VeniceAttestationTrustLevel.locallyBoundUnchained;

    return VeniceAttestationPolicyEvaluation(
      passed: passed,
      failures: List<String>.unmodifiable(failures),
      trustLevel: trustLevel,
      nonceBoundLocally: nonceBoundLocally,
      nonceBindingMethod: nonceBindingMethod,
      tdxQuoteSignatureVerified: tdxQuoteSignatureVerified,
      qeReportBindingVerified: qeReportBindingVerified,
      pckCertChainVerified: pckCertChainVerified,
      measurementsPinnedAndVerified: measurementsPinnedAndVerified,
      qeIdentityVerified: qeIdentityVerified,
      tcbPolicyVerified: tcbPolicyVerified,
    );
  }

  static void _evaluateQuoteCryptoChecks({
    required ParsedTdxQuote parsedTdxQuote,
    required bool requireVerifiedChain,
    required List<String> failures,
  }) {
    if (parsedTdxQuote.qeDebugMode == true) {
      failures.add(
        'TDX Quoting Enclave report has SGX DEBUG mode enabled.',
      );
    }

    // Quote signature: in strict/requireVerifiedChain mode, missing or null is
    // ALWAYS a failure; in non-strict mode, a present invalid signature still
    // hard-fails.
    if (requireVerifiedChain) {
      if (!parsedTdxQuote.hasQuoteSignature ||
          parsedTdxQuote.tdxQuoteSignatureVerified != true) {
        failures.add(
          parsedTdxQuote.cryptoVerificationError ??
              'TDX quote ECDSA P-256 signature is missing or invalid.',
        );
      }
      if (parsedTdxQuote.certDataType != _tdxCertDataTypeQeReport) {
        failures.add(
          'TDX quote certification data type ${parsedTdxQuote.certDataType} does not include an Intel QE report and PCK certificate chain (expected type 6).',
        );
      } else {
        if (parsedTdxQuote.qeReportBindingVerified != true) {
          failures.add(
            parsedTdxQuote.cryptoVerificationError ??
                'TDX QE report REPORTDATA binding does not match SHA-256(attestationPublicKey || qeAuthData).',
          );
        }
        if (parsedTdxQuote.qeReportSignatureVerified != true) {
          failures.add(
            parsedTdxQuote.cryptoVerificationError ??
                'TDX QE report ECDSA P-256 signature failed verification against the Leaf PCK certificate.',
          );
        }
        if (parsedTdxQuote.pckCertChainVerified != true) {
          failures.add(
            parsedTdxQuote.cryptoVerificationError ??
                'PCK X.509 certificate chain did not verify to the pinned Intel SGX Root CA.',
          );
        }
      }
    } else {
      // Non-strict mode still hard-fails on any cryptographically invalid
      // signature, broken QE binding, or malformed/invalid cert chain.
      if (parsedTdxQuote.hasQuoteSignature &&
          parsedTdxQuote.tdxQuoteSignatureVerified != true) {
        failures.add(
          parsedTdxQuote.cryptoVerificationError ??
              'TDX quote ECDSA P-256 signature verification failed.',
        );
      }
      if (parsedTdxQuote.certDataType == _tdxCertDataTypeQeReport) {
        if (parsedTdxQuote.qeReportBindingVerified != true) {
          failures.add(
            parsedTdxQuote.cryptoVerificationError ??
                'TDX QE report REPORTDATA binding verification failed.',
          );
        }
        if (parsedTdxQuote.qeReportSignatureVerified != true) {
          failures.add(
            parsedTdxQuote.cryptoVerificationError ??
                'TDX QE report signature verification failed.',
          );
        }
        if (parsedTdxQuote.certChainSignatureInvalid) {
          failures.add(
            parsedTdxQuote.cryptoVerificationError ??
                'PCK X.509 certificate chain is invalid or malformed.',
          );
        }
      }
    }
  }

  static ({
    bool measurementsPinnedAndVerified,
    bool qeIdentityVerified,
    bool tcbPolicyVerified,
  }) _evaluatePinPolicy({
    required ParsedTdxQuote parsedTdxQuote,
    required String expectedModelId,
    required VeniceAttestationPinPolicy pinPolicy,
    required List<String> failures,
  }) {
    var measurementsPinnedAndVerified = false;
    final applicablePins = pinPolicy.measurementPins
        .where((p) => p.appliesToModel(expectedModelId) && p.hasAnyMeasurement)
        .toList();
    if (applicablePins.isNotEmpty) {
      final matched = applicablePins.any((p) => p.matchesQuote(parsedTdxQuote));
      if (matched) {
        measurementsPinnedAndVerified = true;
      } else {
        failures.add(
          'TDX enclave measurements (MRTD/RTMR) do not match any pinned allowlist entry for $expectedModelId.',
        );
      }
    } else if (pinPolicy.requireMeasurementPin) {
      failures.add(
        'Enclave measurement pinning is required, but no MRTD/RTMR allowlist entries are configured for $expectedModelId.',
      );
    }

    var qeIdentityVerified = false;
    if (pinPolicy.hasQeIdentityPolicy) {
      var qeOk = true;
      if (pinPolicy.allowedQeMrSigners.isNotEmpty) {
        final allowed = pinPolicy.allowedQeMrSigners.map(_normalizeHex).toSet();
        final actual = parsedTdxQuote.qeMrSigner != null
            ? _normalizeHex(parsedTdxQuote.qeMrSigner!)
            : '';
        if (actual.isEmpty || !allowed.contains(actual)) {
          qeOk = false;
          failures.add(
            'Quoting Enclave MRSIGNER does not match the pinned Intel QE identity allowlist.',
          );
        }
      }
      if (pinPolicy.expectedQeIsvProdId != null) {
        if (parsedTdxQuote.qeIsvProdId != pinPolicy.expectedQeIsvProdId) {
          qeOk = false;
          failures.add(
            'Quoting Enclave ISVPRODID (${parsedTdxQuote.qeIsvProdId}) does not match expected ${pinPolicy.expectedQeIsvProdId}.',
          );
        }
      }
      if (pinPolicy.minQeIsvSvn != null) {
        if (parsedTdxQuote.qeIsvSvn == null ||
            parsedTdxQuote.qeIsvSvn! < pinPolicy.minQeIsvSvn!) {
          qeOk = false;
          failures.add(
            'Quoting Enclave ISVSVN (${parsedTdxQuote.qeIsvSvn}) is below minimum required ${pinPolicy.minQeIsvSvn}.',
          );
        }
      }
      qeIdentityVerified = qeOk;
    }

    var tcbPolicyVerified = false;
    if (pinPolicy.hasTcbPolicy) {
      var tcbOk = true;
      if (pinPolicy.minTeeTcbSvn != null) {
        final minSvn = pinPolicy.minTeeTcbSvn!;
        final actualSvn = VeniceE2eeCrypto.parseHex(parsedTdxQuote.teeTcbSvn);
        if (minSvn.length != 16 || actualSvn == null || actualSvn.length != 16) {
          tcbOk = false;
          failures.add('TDX TEE TCB SVN is malformed or cannot be compared.');
        } else {
          for (var i = 0; i < 16; i++) {
            if (actualSvn[i] < minSvn[i]) {
              tcbOk = false;
              failures.add(
                'TDX TEE TCB SVN component $i (${actualSvn[i]}) is below minimum required ${minSvn[i]}.',
              );
              break;
            }
          }
        }
      }
      if (pinPolicy.revokedCertFingerprints.isNotEmpty) {
        final revoked =
            pinPolicy.revokedCertFingerprints.map(_normalizeHex).toSet();
        final chainFps = <String>{
          ...parsedTdxQuote.certChainFingerprints.map(_normalizeHex),
          if (parsedTdxQuote.rootCaFingerprint != null)
            _normalizeHex(parsedTdxQuote.rootCaFingerprint!),
        };
        final hit = chainFps.intersection(revoked);
        if (hit.isNotEmpty) {
          tcbOk = false;
          failures.add(
            'PCK certificate chain contains a revoked certificate (${hit.first}).',
          );
        }
      }
      tcbPolicyVerified = tcbOk;
    }

    return (
      measurementsPinnedAndVerified: measurementsPinnedAndVerified,
      qeIdentityVerified: qeIdentityVerified,
      tcbPolicyVerified: tcbPolicyVerified,
    );
  }

  /// Fetches Venice model capabilities from `GET $apiUrl/models`.
  static Future<List<VeniceModelCapabilities>> fetchModelCapabilities(
    Dio dio, {
    required String apiUrl,
    required String apiKey,
  }) async {
    final baseUrl = _normalizeBaseUrl(apiUrl);
    final response = await dio.get<dynamic>(
      '$baseUrl/models',
      options: Options(
        headers: _authHeaders(apiKey),
        followRedirects: false,
      ),
    );

    final dynamic body = response.data is String
        ? jsonDecode(response.data as String)
        : response.data;

    final List<dynamic> items;
    if (body is Map<dynamic, dynamic> && body['data'] is List<dynamic>) {
      items = body['data'] as List<dynamic>;
    } else if (body is List<dynamic>) {
      items = body;
    } else {
      throw const VeniceE2eeSecurityException(
        'invalid_models_response',
        'Venice /models response did not contain a model list.',
      );
    }

    final models = <VeniceModelCapabilities>[];
    for (final item in items) {
      if (item is Map<dynamic, dynamic>) {
        final mapped = _asStringMap(item);
        final capabilities = VeniceModelCapabilities.fromModelsApiJson(mapped);
        if (capabilities.id.isNotEmpty) {
          models.add(capabilities);
        }
      }
    }
    return models;
  }

  /// Generates a fresh 32-byte random nonce, fetches TEE attestation from
  /// `GET $apiUrl/tee/attestation`, parses and cryptographically verifies the
  /// Intel TDX quote locally, and evaluates the strict E2EE attestation policy.
  static Future<VeniceAttestationResult> fetchAndVerifyAttestation(
    Dio dio, {
    required String apiUrl,
    required String apiKey,
    required String modelId,
    Set<String>? trustedRootFingerprints,
    DateTime? verificationTime,
    bool requireVerifiedChain = true,
    VeniceAttestationPinPolicy pinPolicy = VeniceAttestationPinPolicy.unpinned,
  }) async {
    final baseUrl = _normalizeBaseUrl(apiUrl);
    final clientNonce = VeniceE2eeCrypto.generateSecureNonceHex(32);

    final response = await dio.get<dynamic>(
      '$baseUrl/tee/attestation',
      queryParameters: <String, dynamic>{
        'model': modelId,
        'nonce': clientNonce,
      },
      options: Options(
        headers: _authHeaders(apiKey),
        followRedirects: false,
      ),
    );

    final dynamic rawData = response.data is String
        ? jsonDecode(response.data as String)
        : response.data;
    if (rawData is! Map<dynamic, dynamic>) {
      throw const VeniceE2eeSecurityException(
        'invalid_attestation_response',
        'Venice /tee/attestation response was not a JSON object.',
      );
    }

    return buildAndEvaluateAttestationResult(
      _asStringMap(rawData),
      clientNonce: clientNonce,
      expectedModelId: modelId,
      trustedRootFingerprints: trustedRootFingerprints,
      verificationTime: verificationTime,
      requireVerifiedChain: requireVerifiedChain,
      pinPolicy: pinPolicy,
    );
  }

  /// Builds a [VeniceAttestationResult] from a raw `/tee/attestation` JSON
  /// payload and evaluates [evaluateE2eeAttestationPolicy].
  static VeniceAttestationResult buildAndEvaluateAttestationResult(
    Map<String, dynamic> responseJson, {
    required String clientNonce,
    required String expectedModelId,
    DateTime? fetchedAt,
    Set<String>? trustedRootFingerprints,
    DateTime? verificationTime,
    bool requireVerifiedChain = true,
    VeniceAttestationPinPolicy pinPolicy = VeniceAttestationPinPolicy.unpinned,
  }) {
    final intelQuote = _nonEmptyString(responseJson['intel_quote']);
    final parsedTdxQuote = intelQuote != null
        ? parseTdxQuote(
            intelQuote,
            trustedRootFingerprints: trustedRootFingerprints,
            verificationTime: verificationTime,
          )
        : null;

    final rawNvidia = responseJson['nvidia_payload'];
    NvidiaPayload? nvidiaPayload;
    var nvidiaPayloadInvalid = false;
    if (rawNvidia != null) {
      if (rawNvidia is String) {
        if (rawNvidia.isNotEmpty) {
          nvidiaPayload = _parseNvidiaPayloadString(rawNvidia);
          if (nvidiaPayload == null) {
            nvidiaPayloadInvalid = true;
          }
        }
      } else if (rawNvidia is Map<dynamic, dynamic>) {
        nvidiaPayload = NvidiaPayload.fromJson(_asStringMap(rawNvidia));
      } else {
        nvidiaPayloadInvalid = true;
      }
    }

    final rawServerVerification = responseJson['server_verification'];
    final serverVerification = rawServerVerification is Map<dynamic, dynamic>
        ? ServerVerification.fromJson(_asStringMap(rawServerVerification))
        : null;

    final signingKey = _nonEmptyString(responseJson['signing_key']) ??
        _nonEmptyString(responseJson['signing_public_key']);

    final preliminary = VeniceAttestationResult(
      serverVerified: responseJson['verified'] == true,
      nonce: responseJson['nonce']?.toString() ?? '',
      clientNonce: clientNonce,
      attestedModel: responseJson['model']?.toString() ?? '',
      teeProvider: _nonEmptyString(responseJson['tee_provider']),
      signingKey: signingKey,
      signingAddress: _nonEmptyString(responseJson['signing_address']),
      intelQuote: intelQuote,
      parsedTdxQuote: parsedTdxQuote,
      nvidiaPayload: nvidiaPayload,
      nvidiaPayloadInvalid: nvidiaPayloadInvalid,
      serverVerification: serverVerification,
      fetchedAt: fetchedAt ?? DateTime.now().toUtc(),
    );

    final evaluation = _evaluateE2eeAttestationPolicyInternal(
      preliminary,
      expectedModelId,
      parsedTdxQuote: parsedTdxQuote,
      usingDefaultIntelRoot: trustedRootFingerprints == null,
      requireVerifiedChain: requireVerifiedChain,
      pinPolicy: pinPolicy,
    );

    return preliminary.copyWith(
      keyBoundLocally: evaluation.keyBoundLocally,
      nonceBoundLocally: evaluation.nonceBoundLocally,
      nonceBindingMethod: evaluation.nonceBindingMethod,
      tdxQuoteSignatureVerified: evaluation.tdxQuoteSignatureVerified,
      qeReportBindingVerified: evaluation.qeReportBindingVerified,
      pckCertChainVerified: evaluation.pckCertChainVerified,
      measurementsPinnedAndVerified: evaluation.measurementsPinnedAndVerified,
      qeIdentityVerified: evaluation.qeIdentityVerified,
      tcbPolicyVerified: evaluation.tcbPolicyVerified,
      trustLevel: evaluation.trustLevel,
      policyPassed: evaluation.passed,
      policyFailures: evaluation.failures,
    );
  }

  /// Fetches the enclave completion signature from `GET $apiUrl/tee/signature`
  /// and verifies it cryptographically against the attested
  /// [expectedSigningAddress].
  ///
  /// Distinguishes cryptographic / signer-binding mismatches
  /// ([VeniceSignatureStatus.failed]) from transient network/HTTP errors
  /// ([VeniceSignatureStatus.error]).
  static Future<VeniceSignatureVerificationResult> verifyCompletionSignature(
    Dio dio, {
    required String apiUrl,
    required String apiKey,
    required String modelId,
    required String requestId,
    required String expectedSigningAddress,
    required String expectedContent,
    String? expectedReasoning,
    String? expectedRequest,
    String? expectedRawResponse,
    bool allowSameRequestReverify = false,
  }) async {
    if (expectedRequest != null) {
      final hasReasoning =
          expectedReasoning != null && expectedReasoning.isNotEmpty;
      return verifyCompletionSignatureByHashes(
        dio,
        apiUrl: apiUrl,
        apiKey: apiKey,
        modelId: modelId,
        requestId: requestId,
        expectedSigningAddress: expectedSigningAddress,
        expectedRequestHash: _sha256Hex(expectedRequest),
        expectedContentHash: _sha256Hex(expectedContent),
        expectedCombinedReasoningContentHash: hasReasoning
            ? _sha256Hex('$expectedReasoning$expectedContent')
            : null,
        expectedRawResponseHash: expectedRawResponse != null
            ? _sha256Hex(expectedRawResponse)
            : null,
        allowSameRequestReverify: allowSameRequestReverify,
      );
    }

    return _fetchAndVerifyCompletionSignature(
      dio,
      apiUrl: apiUrl,
      apiKey: apiKey,
      modelId: modelId,
      requestId: requestId,
      expectedSigningAddress: expectedSigningAddress,
      verifyPayload: ({
        required String signedText,
        required String signatureHex,
        required String normalizedExpected,
        required _VeniceSignatureProxyContext proxyContext,
      }) {
        final result = VeniceE2eeCrypto.verifyResponseSignature(
          signedText: signedText,
          signatureHex: signatureHex,
          expectedSigningAddress: normalizedExpected,
          expectedContent: expectedContent,
          requestId: requestId,
        );

        final hasReasoning =
            expectedReasoning != null && expectedReasoning.isNotEmpty;
        if (!hasReasoning) {
          if (!result.verified &&
              result.recoveredAddress == normalizedExpected) {
            return _tryVerifyProxyReportedSignature(
              result: result,
              signedText: signedText,
              normalizedExpected: normalizedExpected,
              requestId: requestId,
              modelId: modelId,
              hasReasoning: false,
              proxyContext: proxyContext,
              allowSameRequestReverify: allowSameRequestReverify,
            );
          }
          return result;
        }

        final combinedReasoningAndContent =
            '$expectedReasoning$expectedContent';
        if (!result.verified && result.recoveredAddress == normalizedExpected) {
          final combinedResult = VeniceE2eeCrypto.verifyResponseSignature(
            signedText: signedText,
            signatureHex: signatureHex,
            expectedSigningAddress: normalizedExpected,
            expectedContent: combinedReasoningAndContent,
            requestId: requestId,
          );
          if (combinedResult.verified) {
            return combinedResult.copyWith(reasoningCoveredBySignature: true);
          }
          return _tryVerifyProxyReportedSignature(
            result: result,
            signedText: signedText,
            normalizedExpected: normalizedExpected,
            requestId: requestId,
            modelId: modelId,
            hasReasoning: true,
            proxyContext: proxyContext,
            allowSameRequestReverify: allowSameRequestReverify,
          );
        }

        if (result.verified) {
          return result.copyWith(
            reasoningCoveredBySignature:
                signedText == combinedReasoningAndContent,
          );
        }

        return result;
      },
    );
  }

  /// Fetches `/tee/signature` and verifies the EIP-191 response signature
  /// using precomputed SHA-256 hex digests so callers never retain decrypted
  /// plaintext chat content on the Dart heap after streaming completes (E-9).
  static Future<VeniceSignatureVerificationResult>
      verifyCompletionSignatureByHashes(
    Dio dio, {
    required String apiUrl,
    required String apiKey,
    required String modelId,
    required String requestId,
    required String expectedSigningAddress,
    required String expectedRequestHash,
    required String expectedContentHash,
    String? expectedCombinedReasoningContentHash,
    String? expectedRawResponseHash,
    bool allowSameRequestReverify = false,
  }) {
    return _fetchAndVerifyCompletionSignature(
      dio,
      apiUrl: apiUrl,
      apiKey: apiKey,
      modelId: modelId,
      requestId: requestId,
      expectedSigningAddress: expectedSigningAddress,
      verifyPayload: ({
        required String signedText,
        required String signatureHex,
        required String normalizedExpected,
        required _VeniceSignatureProxyContext proxyContext,
      }) {
        final result = VeniceE2eeCrypto.verifyResponseSignatureByHashes(
          signedText: signedText,
          signatureHex: signatureHex,
          expectedSigningAddress: normalizedExpected,
          expectedRequestHash: expectedRequestHash,
          expectedContentHash: expectedContentHash,
          expectedRawResponseHash: expectedRawResponseHash,
          requestId: requestId,
        );

        final combinedHash = expectedCombinedReasoningContentHash;
        final hasReasoning = combinedHash != null && combinedHash.isNotEmpty;
        if (!hasReasoning) {
          if (!result.verified &&
              result.recoveredAddress == normalizedExpected) {
            return _tryVerifyProxyReportedSignature(
              result: result,
              signedText: signedText,
              normalizedExpected: normalizedExpected,
              requestId: requestId,
              modelId: modelId,
              hasReasoning: false,
              proxyContext: proxyContext,
              allowSameRequestReverify: allowSameRequestReverify,
            );
          }
          return result;
        }

        if (!result.verified && result.recoveredAddress == normalizedExpected) {
          final combinedResult =
              VeniceE2eeCrypto.verifyResponseSignatureByHashes(
            signedText: signedText,
            signatureHex: signatureHex,
            expectedSigningAddress: normalizedExpected,
            expectedRequestHash: expectedRequestHash,
            expectedContentHash: combinedHash,
            expectedRawResponseHash: expectedRawResponseHash,
            requestId: requestId,
          );
          if (combinedResult.verified) {
            return combinedResult.copyWith(reasoningCoveredBySignature: true);
          }
          return _tryVerifyProxyReportedSignature(
            result: result,
            signedText: signedText,
            normalizedExpected: normalizedExpected,
            requestId: requestId,
            modelId: modelId,
            hasReasoning: true,
            proxyContext: proxyContext,
            allowSameRequestReverify: allowSameRequestReverify,
          );
        }

        if (result.verified) {
          final rawPair = expectedRawResponseHash != null
              ? '$expectedRequestHash:$expectedRawResponseHash'
              : null;
          final combinedPair = '$expectedRequestHash:$combinedHash';
          final coversReasoning = (rawPair != null && signedText == rawPair) ||
              signedText == combinedPair;
          return result.copyWith(reasoningCoveredBySignature: coversReasoning);
        }

        return result;
      },
    );
  }

  static final RegExp _sha256Hex64Pattern = RegExp(r'^[0-9a-fA-F]{64}$');

  /// Validates a Venice proxy-forwarded upstream TEE signature when the
  /// enclave's EIP-191 ECDSA signature already recovered [normalizedExpected],
  /// but local SHA-256 hash recomputation cannot match because Venice's outer
  /// API proxy rewrites the JSON request (mapping `model` -> `upstream_model`,
  /// stripping `venice_parameters`) and SSE envelope (remapping `model`,
  /// appending cost metadata).
  ///
  /// Requires:
  /// - explicit request ID binding (`requested_request_id` or `receipt.chat_id`
  ///   matching [requestId]),
  /// - non-empty `upstream_model` distinct from [modelId],
  /// - strict signed text format: `<sha256>:<sha256>` (e.g. Phala `aci/1`) or
  ///   `<upstream_model>:<sha256>:<sha256>` (e.g. NEAR AI), and
  /// - matching `receipt.event_log` `request.received`/`response.returned`
  ///   hashes when an `aci/1` receipt is present.
  /// Proxy-path signed texts already accepted, mapped to the request ID they
  /// vouched for (insertion-ordered, bounded). In-memory only.
  static final Map<String, String> _proxySignedTextRequestIds =
      <String, String>{};
  static const int _maxProxyReplayEntries = 1024;

  @visibleForTesting
  static void resetProxySignatureReplayGuardForTesting() =>
      _proxySignedTextRequestIds.clear();

  static VeniceSignatureVerificationResult _tryVerifyProxyReportedSignature({
    required VeniceSignatureVerificationResult result,
    required String signedText,
    required String normalizedExpected,
    required String requestId,
    required String modelId,
    required bool hasReasoning,
    required _VeniceSignatureProxyContext proxyContext,
    bool allowSameRequestReverify = false,
  }) {
    final upstreamModel = proxyContext.upstreamModel;
    final reportedRequestId = proxyContext.reportedRequestId;
    if (reportedRequestId != requestId ||
        upstreamModel == null ||
        upstreamModel.isEmpty ||
        upstreamModel == modelId) {
      return result;
    }

    String? reportedReqHash;
    String? reportedRespHash;
    final parts = signedText.split(':');
    if (parts.length == 2 &&
        _sha256Hex64Pattern.hasMatch(parts[0]) &&
        _sha256Hex64Pattern.hasMatch(parts[1])) {
      reportedReqHash = parts[0].toLowerCase();
      reportedRespHash = parts[1].toLowerCase();
    } else if (parts.length >= 3) {
      final respCandidate = parts[parts.length - 1];
      final reqCandidate = parts[parts.length - 2];
      final prefixModel = parts.sublist(0, parts.length - 2).join(':');
      if (prefixModel == upstreamModel &&
          _sha256Hex64Pattern.hasMatch(reqCandidate) &&
          _sha256Hex64Pattern.hasMatch(respCandidate)) {
        reportedReqHash = reqCandidate.toLowerCase();
        reportedRespHash = respCandidate.toLowerCase();
      }
    }

    if (reportedReqHash == null || reportedRespHash == null) {
      return result;
    }

    // Replay guard: the signed text is not bound to locally recomputable
    // content, so the same enclave-signed text must never vouch for a second
    // completion — even if a malicious proxy reuses the same SSE `id`. Only an
    // explicit manual re-verification of the same recorded request ID is
    // permitted to match an already-seen signed text.
    final replayKey = '$normalizedExpected|$signedText';
    final previousRequestId = _proxySignedTextRequestIds[replayKey];
    if (previousRequestId != null &&
        (!allowSameRequestReverify || previousRequestId != requestId)) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        status: VeniceSignatureStatus.failed,
        recoveredAddress: result.recoveredAddress,
        expectedAddress: normalizedExpected,
        signedText: signedText,
        error: 'Venice signature replay: this enclave-signed text was already '
            'used for a prior request.',
        verifiedAt: result.verifiedAt,
      );
    }

    if (proxyContext.receiptRequestHash != null &&
        proxyContext.receiptRequestHash != reportedReqHash) {
      return result;
    }
    if (proxyContext.receiptResponseHash != null &&
        proxyContext.receiptResponseHash != reportedRespHash) {
      return result;
    }

    _proxySignedTextRequestIds.remove(replayKey);
    _proxySignedTextRequestIds[replayKey] = requestId;
    while (_proxySignedTextRequestIds.length > _maxProxyReplayEntries) {
      _proxySignedTextRequestIds.remove(_proxySignedTextRequestIds.keys.first);
    }

    return VeniceSignatureVerificationResult(
      requestId: requestId,
      verified: true,
      status: VeniceSignatureStatus.verified,
      recoveredAddress: result.recoveredAddress,
      expectedAddress: normalizedExpected,
      signedText: signedText,
      hashesVerifiedLocally: false,
      reasoningCoveredBySignature: hasReasoning ? false : null,
      verifiedAt: result.verifiedAt,
    );
  }

  static Future<VeniceSignatureVerificationResult>
      _fetchAndVerifyCompletionSignature(
    Dio dio, {
    required String apiUrl,
    required String apiKey,
    required String modelId,
    required String requestId,
    required String expectedSigningAddress,
    required VeniceSignatureVerificationResult Function({
      required String signedText,
      required String signatureHex,
      required String normalizedExpected,
      required _VeniceSignatureProxyContext proxyContext,
    }) verifyPayload,
  }) async {
    final now = DateTime.now().toUtc();
    final normalizedExpected = _normalizeHex(expectedSigningAddress);
    if (normalizedExpected.isEmpty) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        status: VeniceSignatureStatus.failed,
        expectedAddress: normalizedExpected,
        error:
            'Attested signing address is missing; cannot verify response signature.',
        verifiedAt: now,
      );
    }

    try {
      final baseUrl = _normalizeBaseUrl(apiUrl);
      final response = await dio.get<dynamic>(
        '$baseUrl/tee/signature',
        queryParameters: <String, dynamic>{
          'request_id': requestId,
          'model': modelId,
        },
        options: Options(
          headers: _authHeaders(apiKey),
          followRedirects: false,
        ),
      );

      final dynamic rawData = response.data is String
          ? jsonDecode(response.data as String)
          : response.data;
      if (rawData is! Map<dynamic, dynamic>) {
        return VeniceSignatureVerificationResult(
          requestId: requestId,
          verified: false,
          status: VeniceSignatureStatus.failed,
          expectedAddress: normalizedExpected,
          error: 'TEE signature response was not a JSON object.',
          verifiedAt: now,
        );
      }

      final json = _asStringMap(rawData);
      final signedText = _nonEmptyString(json['text']);
      final dynamic rawSig = json['signature'];
      String? signatureHex;
      if (rawSig is String && rawSig.isNotEmpty) {
        signatureHex = rawSig;
      } else if (rawSig is Map<dynamic, dynamic>) {
        signatureHex = _nonEmptyString(rawSig['value']);
      }

      // Never trust an arbitrary signing_address returned by /tee/signature:
      // if present, it MUST match the attested enclave signing address.
      final reportedSigAddr = _nonEmptyString(json['signing_address']);
      if (reportedSigAddr != null &&
          _normalizeHex(reportedSigAddr) != normalizedExpected) {
        return VeniceSignatureVerificationResult(
          requestId: requestId,
          verified: false,
          status: VeniceSignatureStatus.failed,
          recoveredAddress: _normalizeHex(reportedSigAddr),
          expectedAddress: normalizedExpected,
          signedText: signedText,
          error:
              'TEE signature response signing_address (${_normalizeHex(reportedSigAddr)}) does not match attested enclave address ($normalizedExpected).',
          verifiedAt: now,
        );
      }

      final reportedModel = _nonEmptyString(json['model']);
      if (reportedModel != null && reportedModel != modelId) {
        return VeniceSignatureVerificationResult(
          requestId: requestId,
          verified: false,
          status: VeniceSignatureStatus.failed,
          expectedAddress: normalizedExpected,
          signedText: signedText,
          error:
              'TEE signature response model ($reportedModel) does not match requested model ($modelId).',
          verifiedAt: now,
        );
      }

      final rawReceipt = json['receipt'];
      final receipt = rawReceipt is Map<dynamic, dynamic>
          ? _asStringMap(rawReceipt)
          : null;
      final reportedReqId = _nonEmptyString(json['requested_request_id']) ??
          _nonEmptyString(receipt?['chat_id']);
      if (reportedReqId != null && reportedReqId != requestId) {
        return VeniceSignatureVerificationResult(
          requestId: requestId,
          verified: false,
          status: VeniceSignatureStatus.failed,
          expectedAddress: normalizedExpected,
          signedText: signedText,
          error:
              'TEE signature response request ID ($reportedReqId) does not match expected request ID ($requestId).',
          verifiedAt: now,
        );
      }

      String? receiptReqHash;
      String? receiptRespHash;
      final eventLog = receipt?['event_log'];
      if (eventLog is List<dynamic>) {
        for (final entry in eventLog) {
          if (entry is! Map<dynamic, dynamic>) continue;
          final type = _nonEmptyString(entry['type']);
          final bodyHash = _nonEmptyString(entry['body_hash']);
          if (bodyHash == null) continue;
          final normalizedHash = bodyHash
              .toLowerCase()
              .replaceFirst(RegExp(r'^sha256:'), '');
          if (type == 'request.received') {
            receiptReqHash = normalizedHash;
          } else if (type == 'response.returned') {
            receiptRespHash = normalizedHash;
          }
        }
      }

      if (signedText == null || signatureHex == null) {
        return VeniceSignatureVerificationResult(
          requestId: requestId,
          verified: false,
          status: VeniceSignatureStatus.failed,
          expectedAddress: normalizedExpected,
          signedText: signedText,
          error:
              'TEE signature response did not include signed text and signature value.',
          verifiedAt: now,
        );
      }

      return verifyPayload(
        signedText: signedText,
        signatureHex: signatureHex,
        normalizedExpected: normalizedExpected,
        proxyContext: _VeniceSignatureProxyContext(
          reportedRequestId: reportedReqId,
          upstreamModel: _nonEmptyString(json['upstream_model']),
          teeProvider: _nonEmptyString(json['tee_provider']),
          receiptRequestHash: receiptReqHash,
          receiptResponseHash: receiptRespHash,
        ),
      );
    } on DioException catch (e) {
      final statusCode = e.response?.statusCode;
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        status: VeniceSignatureStatus.error,
        expectedAddress: normalizedExpected,
        error: statusCode != null
            ? 'Failed to fetch TEE signature (HTTP $statusCode).'
            : 'Failed to fetch TEE signature: ${e.message ?? e.type.name}',
        verifiedAt: now,
      );
    } catch (e) {
      return VeniceSignatureVerificationResult(
        requestId: requestId,
        verified: false,
        status: VeniceSignatureStatus.error,
        expectedAddress: normalizedExpected,
        error: 'Failed to verify TEE signature: $e',
        verifiedAt: now,
      );
    }
  }

  /// Submits [payload] directly to NVIDIA's Remote Attestation Service (NRAS
  /// v3), fetches NVIDIA's JWKS from [jwksUrl], cryptographically verifies the
  /// returned JWT signature (`ES384`, `ES256`, or `RS256`), enforces
  /// `eat_nonce == clientNonce`, and parses `x-nvidia-overall-att-result`.
  static Future<NvidiaNrasVerificationResult> verifyNvidiaNras(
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
      if (alg == null ||
          (alg != 'ES384' && alg != 'ES256' && alg != 'RS256')) {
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
          error: 'NRAS JWK key use "$jwkUse" is not valid for signature verification.',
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
      final iss = _nonEmptyString(claims['iss'])?.replaceAll(RegExp(r'/+$'), '');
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
      if (eatNonce == null || _normalizeHex(eatNonce) != normalizedClientNonce) {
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

  static List<String> _evaluateAttestationResponse(
    VeniceAttestationResult attestation,
  ) {
    final failures = <String>[];

    if (attestation.clientNonce.isEmpty ||
        _normalizeHex(attestation.nonce) !=
            _normalizeHex(attestation.clientNonce)) {
      failures.add(
        'Attestation nonce mismatch: the response does not echo the nonce this client sent.',
      );
    }

    if (attestation.nvidiaPayloadInvalid) {
      failures.add('NVIDIA GPU attestation payload is not a valid JSON object.');
    }

    return failures;
  }

  static _QeVerificationResult _verifyQeReportCertData({
    required Uint8List certDataBytes,
    required Uint8List attestationPublicKey64,
    required Set<String>? trustedRootFingerprints,
    required DateTime now,
  }) {
    // Layout of certDataType == 6 (QE Report Certification Data):
    // [0..384]         qeReport (384 bytes)
    // [384..448]       qeReportSignature (64 bytes, ECDSA P-256 r||s)
    // [448..450]       qeAuthDataSize (u16 LE)
    // [450..450+N]     qeAuthData (N bytes)
    // [450+N..452+N]   qeCertDataType (u16 LE)
    // [452+N..456+N]   qeCertDataSize (u32 LE)
    // [456+N..end]     qeCertData
    const minLen = _qeReportBytes + _qeReportSignatureBytes + 2 + 2 + 4;
    if (certDataBytes.length < minLen) {
      return const _QeVerificationResult(
        qeReportBindingVerified: false,
        error: 'TDX QE report certification data is truncated.',
      );
    }

    final view = ByteData.sublistView(certDataBytes);
    final qeReport = Uint8List.fromList(
      certDataBytes.sublist(0, _qeReportBytes),
    );
    final qeReportSig = Uint8List.fromList(
      certDataBytes.sublist(
        _qeReportBytes,
        _qeReportBytes + _qeReportSignatureBytes,
      ),
    );
    final qeAuthDataSize = view.getUint16(
      _qeReportBytes + _qeReportSignatureBytes,
      Endian.little,
    );
    const qeAuthStart = _qeReportBytes + _qeReportSignatureBytes + 2;
    final qeCertHeaderOffset = qeAuthStart + qeAuthDataSize;
    if (qeCertHeaderOffset + 6 > certDataBytes.length) {
      return const _QeVerificationResult(
        qeReportBindingVerified: false,
        error: 'TDX QE authentication data length exceeds certification block.',
      );
    }

    final qeAuthData = certDataBytes.sublist(qeAuthStart, qeCertHeaderOffset);
    final qeCertDataType = view.getUint16(qeCertHeaderOffset, Endian.little);
    final qeCertDataSize =
        view.getUint32(qeCertHeaderOffset + 2, Endian.little);
    final qeCertStart = qeCertHeaderOffset + 6;
    if (qeCertStart + qeCertDataSize > certDataBytes.length) {
      return const _QeVerificationResult(
        qeReportBindingVerified: false,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainSignatureInvalid: true,
        error: 'TDX QE certification data size exceeds quote signature block.',
      );
    }
    for (var i = qeCertStart + qeCertDataSize; i < certDataBytes.length; i++) {
      if (certDataBytes[i] != 0) {
        return const _QeVerificationResult(
          qeReportBindingVerified: false,
          qeReportSignatureVerified: false,
          pckCertChainVerified: false,
          certChainSignatureInvalid: true,
          error:
              'TDX QE certification data contains unexpected trailing bytes.',
        );
      }
    }

    // Extract Quoting Enclave identity metadata from the 384-byte SGX report.
    final qeReportView = ByteData.sublistView(qeReport);
    final qeDebugMode = (qeReport[_qeAttributesOffset] & _sgxAttributesDebugFlag) != 0;
    final qeMrEnclave = VeniceE2eeCrypto.bytesToHex(
      qeReport.sublist(_qeMrEnclaveOffset, _qeMrEnclaveOffset + 32),
    );
    final qeMrSigner = VeniceE2eeCrypto.bytesToHex(
      qeReport.sublist(_qeMrSignerOffset, _qeMrSignerOffset + 32),
    );
    final qeIsvProdId = qeReportView.getUint16(_qeIsvProdIdOffset, Endian.little);
    final qeIsvSvn = qeReportView.getUint16(_qeIsvSvnOffset, Endian.little);

    if (qeDebugMode) {
      return _QeVerificationResult(
        qeReportBindingVerified: false,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: true,
        error: 'TDX Quoting Enclave report has SGX DEBUG mode enabled.',
      );
    }

    // Verify QE report binding:
    // qeReport.reportData[0..32] == SHA-256(attestationPublicKey || qeAuthData)
    final bindingInput = Uint8List(
      attestationPublicKey64.length + qeAuthData.length,
    )
      ..setRange(0, attestationPublicKey64.length, attestationPublicKey64)
      ..setRange(
        attestationPublicKey64.length,
        attestationPublicKey64.length + qeAuthData.length,
        qeAuthData,
      );
    final expectedHash = VeniceE2eeCrypto.sha256Bytes(bindingInput);
    final actualQeReportDataHash = Uint8List.fromList(
      qeReport.sublist(_qeReportDataOffset, _qeReportDataOffset + 32),
    );
    final bindingOk = VeniceE2eeCrypto.constantTimeEquals(
      expectedHash,
      actualQeReportDataHash,
    );
    if (!bindingOk) {
      return _QeVerificationResult(
        qeReportBindingVerified: false,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error:
            'TDX QE report REPORTDATA[0..32] does not match SHA-256(attestationPublicKey || qeAuthData).',
      );
    }

    if (qeCertDataType != _tdxCertDataTypePckCertChain) {
      return _QeVerificationResult(
        qeReportBindingVerified: true,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainSignatureInvalid: true,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error:
            'TDX QE certification data type $qeCertDataType is not an embedded PEM PCK certificate chain (expected type 5).',
      );
    }

    final qeCertBytes = certDataBytes.sublist(
      qeCertStart,
      qeCertStart + qeCertDataSize,
    );
    String pemBundle;
    try {
      pemBundle = utf8.decode(qeCertBytes);
    } catch (_) {
      return _QeVerificationResult(
        qeReportBindingVerified: true,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainSignatureInvalid: true,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error: 'PCK certificate chain payload is not valid UTF-8 PEM.',
      );
    }

    final certDers = _extractPemCertificates(pemBundle);
    if (certDers == null || certDers.isEmpty) {
      return _QeVerificationResult(
        qeReportBindingVerified: true,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainSignatureInvalid: true,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error: 'PCK certificate chain PEM bundle is empty or malformed.',
      );
    }

    final certs = <_ParsedX509Certificate>[];
    for (final der in certDers) {
      final parsed = _parseX509Certificate(der);
      if (parsed == null) {
        return _QeVerificationResult(
          qeReportBindingVerified: true,
          qeReportSignatureVerified: false,
          pckCertChainVerified: false,
          certChainSignatureInvalid: true,
          qeMrSigner: qeMrSigner,
          qeMrEnclave: qeMrEnclave,
          qeIsvProdId: qeIsvProdId,
          qeIsvSvn: qeIsvSvn,
          qeDebugMode: qeDebugMode,
          error: 'Failed to parse X.509 certificate in PCK certificate chain.',
        );
      }
      certs.add(parsed);
    }

    if (certs.length < 2) {
      return _QeVerificationResult(
        qeReportBindingVerified: true,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainSignatureInvalid: true,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error:
            'PCK certificate chain must contain at least a Leaf PCK certificate and an issuing CA certificate.',
      );
    }

    final certChainFingerprints = List<String>.unmodifiable(
      certs.map(
        (c) => VeniceE2eeCrypto.bytesToHex(
          VeniceE2eeCrypto.sha256Bytes(c.rawDer),
        ),
      ),
    );

    // Enforce X.509 basicConstraints (CA/pathLen) and keyUsage across chain (R1 / B4).
    final leaf = certs.first;
    if (leaf.isCa == true) {
      return _QeVerificationResult(
        qeReportBindingVerified: true,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainSignatureInvalid: true,
        certChainFingerprints: certChainFingerprints,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error: 'Leaf PCK certificate must not have basicConstraints CA=true.',
      );
    }
    if (!leaf.hasKeyUsage || !leaf.keyUsageDigitalSignature) {
      return _QeVerificationResult(
        qeReportBindingVerified: true,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainSignatureInvalid: true,
        certChainFingerprints: certChainFingerprints,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error:
            'Leaf PCK certificate is missing required keyUsage digitalSignature.',
      );
    }
    for (var i = 1; i < certs.length; i++) {
      final ca = certs[i];
      if (!ca.hasBasicConstraints || ca.isCa != true) {
        return _QeVerificationResult(
          qeReportBindingVerified: true,
          qeReportSignatureVerified: false,
          pckCertChainVerified: false,
          certChainSignatureInvalid: true,
          certChainFingerprints: certChainFingerprints,
          qeMrSigner: qeMrSigner,
          qeMrEnclave: qeMrEnclave,
          qeIsvProdId: qeIsvProdId,
          qeIsvSvn: qeIsvSvn,
          qeDebugMode: qeDebugMode,
          error:
              'Issuing CA certificate at depth $i is missing basicConstraints CA=true.',
        );
      }
      if (ca.pathLenConstraint != null && (i - 1) > ca.pathLenConstraint!) {
        return _QeVerificationResult(
          qeReportBindingVerified: true,
          qeReportSignatureVerified: false,
          pckCertChainVerified: false,
          certChainSignatureInvalid: true,
          certChainFingerprints: certChainFingerprints,
          qeMrSigner: qeMrSigner,
          qeMrEnclave: qeMrEnclave,
          qeIsvProdId: qeIsvProdId,
          qeIsvSvn: qeIsvSvn,
          qeDebugMode: qeDebugMode,
          error:
              'Issuing CA certificate at depth $i violates pathLenConstraint (${ca.pathLenConstraint}).',
        );
      }
      if (!ca.hasKeyUsage || !ca.keyUsageKeyCertSign) {
        return _QeVerificationResult(
          qeReportBindingVerified: true,
          qeReportSignatureVerified: false,
          pckCertChainVerified: false,
          certChainSignatureInvalid: true,
          certChainFingerprints: certChainFingerprints,
          qeMrSigner: qeMrSigner,
          qeMrEnclave: qeMrEnclave,
          qeIsvProdId: qeIsvProdId,
          qeIsvSvn: qeIsvSvn,
          qeDebugMode: qeDebugMode,
          error:
              'Issuing CA certificate at depth $i is missing required keyUsage keyCertSign.',
        );
      }
    }

    // Verify QE report ECDSA P-256 signature using the Leaf PCK certificate.
    if (leaf.ecPublicKeyBytes == null || leaf.ecCurveOid != _oidPrime256v1) {
      return _QeVerificationResult(
        qeReportBindingVerified: true,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainFingerprints: certChainFingerprints,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error: 'Leaf PCK certificate does not contain a valid P-256 public key.',
      );
    }
    final qeSigValid = VeniceE2eeCrypto.verifyEcdsaP256RawSignature(
      message: qeReport,
      signature64: qeReportSig,
      publicKey64Or65: leaf.ecPublicKeyBytes!,
    );
    if (!qeSigValid) {
      return _QeVerificationResult(
        qeReportBindingVerified: true,
        qeReportSignatureVerified: false,
        pckCertChainVerified: false,
        certChainFingerprints: certChainFingerprints,
        qeMrSigner: qeMrSigner,
        qeMrEnclave: qeMrEnclave,
        qeIsvProdId: qeIsvProdId,
        qeIsvSvn: qeIsvSvn,
        qeDebugMode: qeDebugMode,
        error:
            'TDX QE report ECDSA P-256 signature failed verification against the Leaf PCK certificate.',
      );
    }

    // Verify each X.509 certificate signature up the chain.
    final normalizedTrustedRoots = (trustedRootFingerprints ??
            defaultTrustedIntelRootFingerprints)
        .map(_normalizeHex)
        .toSet();
    final usingDefaultIntelRoot = trustedRootFingerprints == null;

    var allWithinValidity = true;
    for (final cert in certs) {
      if (now.isBefore(cert.notBefore) || now.isAfter(cert.notAfter)) {
        allWithinValidity = false;
      }
    }

    for (var i = 0; i < certs.length - 1; i++) {
      final child = certs[i];
      final parent = certs[i + 1];
      if (!VeniceE2eeCrypto.constantTimeEquals(
        child.issuerDer,
        parent.subjectDer,
      )) {
        return _QeVerificationResult(
          qeReportBindingVerified: true,
          qeReportSignatureVerified: true,
          pckCertChainVerified: false,
          certChainSignatureInvalid: true,
          certChainFingerprints: certChainFingerprints,
          qeMrSigner: qeMrSigner,
          qeMrEnclave: qeMrEnclave,
          qeIsvProdId: qeIsvProdId,
          qeIsvSvn: qeIsvSvn,
          qeDebugMode: qeDebugMode,
          error:
              'PCK certificate chain issuer DN does not match parent subject DN.',
        );
      }
      if (!_verifyX509CertificateSignature(child, parent)) {
        return _QeVerificationResult(
          qeReportBindingVerified: true,
          qeReportSignatureVerified: true,
          pckCertChainVerified: false,
          certChainSignatureInvalid: true,
          certChainFingerprints: certChainFingerprints,
          qeMrSigner: qeMrSigner,
          qeMrEnclave: qeMrEnclave,
          qeIsvProdId: qeIsvProdId,
          qeIsvSvn: qeIsvSvn,
          qeDebugMode: qeDebugMode,
          error:
              'PCK X.509 certificate signature failed verification against parent CA certificate.',
        );
      }
    }

    final topCert = certs.last;
    var rootFingerprint = certChainFingerprints.last;
    var rootPinned = false;

    Uint8List? rootEcPublicKeyBytes;
    String? rootEcCurveOid;

    final topIsSelfIssued = VeniceE2eeCrypto.constantTimeEquals(
      topCert.issuerDer,
      topCert.subjectDer,
    );
    if (topIsSelfIssued) {
      if (!_verifyX509CertificateSignature(topCert, topCert)) {
        return _QeVerificationResult(
          qeReportBindingVerified: true,
          qeReportSignatureVerified: true,
          pckCertChainVerified: false,
          certChainSignatureInvalid: true,
          rootCaFingerprint: rootFingerprint,
          certChainFingerprints: certChainFingerprints,
          qeMrSigner: qeMrSigner,
          qeMrEnclave: qeMrEnclave,
          qeIsvProdId: qeIsvProdId,
          qeIsvSvn: qeIsvSvn,
          qeDebugMode: qeDebugMode,
          error: 'Root CA certificate self-signature verification failed.',
        );
      }
      rootPinned = normalizedTrustedRoots.contains(rootFingerprint);
      rootEcPublicKeyBytes = topCert.ecPublicKeyBytes;
      rootEcCurveOid = topCert.ecCurveOid;
    } else if (usingDefaultIntelRoot) {
      // 2-certificate chain (Leaf PCK -> Intermediate CA): verify top
      // intermediate directly against pinned Intel SGX Root CA P-256 public key.
      final intelRootPub = VeniceE2eeCrypto.parseHex(intelSgxRootCaPublicKeyHex)!;
      if (_verifyX509SignatureWithEcPublicKey(
        cert: topCert,
        issuerEcPublicKey: intelRootPub,
        issuerCurveOid: _oidPrime256v1,
      )) {
        rootPinned = true;
        rootFingerprint = intelSgxRootCaSha256Fingerprint;
        rootEcPublicKeyBytes = intelRootPub;
        rootEcCurveOid = _oidPrime256v1;
      }
    }

    String? chainError;
    if (!allWithinValidity) {
      chainError = 'One or more certificates in the PCK chain are expired or not yet valid.';
    } else if (!rootPinned) {
      chainError =
          'PCK certificate chain root CA ($rootFingerprint) is not in the pinned trusted Intel SGX Root CA set.';
    }

    final leafCert = certs[0];
    final intermediateCert = certs[1];
    final rootCert = certs.length >= 3 ? certs.last : null;
    final pckChainCrlInfo = (leafCert.serialNumberHex != null &&
            intermediateCert.serialNumberHex != null)
        ? IntelPckChainCrlInfo(
            leafSerialHex: leafCert.serialNumberHex!,
            intermediateSerialHex: intermediateCert.serialNumberHex!,
            pckCaType: _inferIntelPckCaType(intermediateCert.commonName),
            intermediateSubjectDer: intermediateCert.subjectDer,
            intermediateIssuerDer: intermediateCert.issuerDer,
            intermediateEcPublicKeyBytes: intermediateCert.ecPublicKeyBytes,
            intermediateEcCurveOid: intermediateCert.ecCurveOid,
            rootEcPublicKeyBytes: rootEcPublicKeyBytes,
            rootEcCurveOid: rootEcCurveOid,
            intermediateCanSignCrl:
                !intermediateCert.hasKeyUsage || intermediateCert.keyUsageCrlSign,
            rootCanSignCrl: rootCert == null ||
                !rootCert.hasKeyUsage ||
                rootCert.keyUsageCrlSign,
          )
        : null;

    return _QeVerificationResult(
      qeReportBindingVerified: true,
      qeReportSignatureVerified: true,
      pckCertChainVerified: rootPinned && allWithinValidity,
      certChainSignatureInvalid: !allWithinValidity,
      rootCaFingerprint: rootFingerprint,
      certChainFingerprints: certChainFingerprints,
      qeMrSigner: qeMrSigner,
      qeMrEnclave: qeMrEnclave,
      qeIsvProdId: qeIsvProdId,
      qeIsvSvn: qeIsvSvn,
      qeDebugMode: qeDebugMode,
      pckChainCrlInfo: pckChainCrlInfo,
      error: chainError,
    );
  }

  static List<Uint8List>? _extractPemCertificates(String pemBundle) {
    final trimmed = pemBundle.replaceAll('\x00', '').trim();
    if (trimmed.isEmpty) return null;
    final matches = _pemCertPattern.allMatches(trimmed).toList();
    if (matches.isEmpty) return null;

    // Reject any non-whitespace garbage outside PEM certificate blocks.
    final stripped = trimmed.replaceAll(_pemCertPattern, '').trim();
    if (stripped.isNotEmpty) return null;

    final out = <Uint8List>[];
    for (final match in matches) {
      final body = match.group(1)?.replaceAll(RegExp(r'\s+'), '') ?? '';
      if (body.isEmpty) return null;
      try {
        final decoded = base64.decode(base64.normalize(body));
        if (decoded.isEmpty) return null;
        out.add(Uint8List.fromList(decoded));
      } catch (_) {
        return null;
      }
    }
    return out;
  }

  static _ParsedX509Certificate? _parseX509Certificate(Uint8List derBytes) {
    try {
      final parser = ASN1Parser(derBytes);
      final rootObj = parser.nextObject();
      if (parser.hasNext()) {
        return null;
      }
      if (rootObj is! ASN1Sequence ||
          rootObj.elements == null ||
          rootObj.elements!.length != 3) {
        return null;
      }
      final tbsObj = rootObj.elements![0];
      final sigAlgObj = rootObj.elements![1];
      final sigValObj = rootObj.elements![2];
      if (tbsObj is! ASN1Sequence ||
          tbsObj.elements == null ||
          tbsObj.encodedBytes == null ||
          sigAlgObj is! ASN1Sequence ||
          sigAlgObj.elements == null ||
          sigAlgObj.elements!.isEmpty ||
          sigValObj is! ASN1BitString ||
          sigValObj.stringValues == null ||
          (sigValObj.unusedbits ?? 0) != 0) {
        return null;
      }

      final sigAlgOidObj = sigAlgObj.elements![0];
      if (sigAlgOidObj is! ASN1ObjectIdentifier ||
          sigAlgOidObj.objectIdentifierAsString == null) {
        return null;
      }
      final sigAlgOid = sigAlgOidObj.objectIdentifierAsString!;

      final tbsElements = tbsObj.elements!;
      var idx = 0;
      var x509Version = 0;
      // Optional explicit [0] version tag (0xA0).
      if (tbsElements.isNotEmpty && tbsElements[0].tag == 0xA0) {
        final versionValBytes = tbsElements[0].valueBytes;
        if (versionValBytes == null) return null;
        final verObj = ASN1Parser(versionValBytes).nextObject();
        if (verObj is! ASN1Integer || verObj.integer == null) return null;
        x509Version = verObj.integer!.toInt();
        idx = 1;
      }
      if (tbsElements.length < idx + 6) return null;

      final serialObj = tbsElements[idx];
      final String? serialNumberHex =
          (serialObj is ASN1Integer && serialObj.integer != null)
              ? serialObj.integer!.toRadixString(16).toLowerCase()
              : null;

      // RFC 5280 §4.1.1.2 / §4.1.2.3: inner TBSCertificate.signature must match
      // the outer Certificate.signatureAlgorithm OID.
      final innerSigAlgObj = tbsElements[idx + 1];
      if (innerSigAlgObj is! ASN1Sequence ||
          innerSigAlgObj.elements == null ||
          innerSigAlgObj.elements!.isEmpty) {
        return null;
      }
      final innerSigOidObj = innerSigAlgObj.elements![0];
      if (innerSigOidObj is! ASN1ObjectIdentifier ||
          innerSigOidObj.objectIdentifierAsString != sigAlgOid) {
        return null;
      }

      final issuerObj = tbsElements[idx + 2];
      final validityObj = tbsElements[idx + 3];
      final subjectObj = tbsElements[idx + 4];
      final spkiObj = tbsElements[idx + 5];
      final commonName = _extractCommonName(subjectObj);

      if (issuerObj.encodedBytes == null ||
          subjectObj.encodedBytes == null ||
          validityObj is! ASN1Sequence ||
          validityObj.elements == null ||
          validityObj.elements!.length < 2 ||
          spkiObj is! ASN1Sequence ||
          spkiObj.elements == null ||
          spkiObj.elements!.length < 2) {
        return null;
      }

      final notBefore = _parseAsn1Time(validityObj.elements![0]);
      final notAfter = _parseAsn1Time(validityObj.elements![1]);
      if (notBefore == null || notAfter == null) return null;

      final spkiAlg = spkiObj.elements![0];
      final spkiKeyBits = spkiObj.elements![1];
      if (spkiAlg is! ASN1Sequence ||
          spkiAlg.elements == null ||
          spkiAlg.elements!.isEmpty ||
          spkiKeyBits is! ASN1BitString ||
          spkiKeyBits.stringValues == null ||
          (spkiKeyBits.unusedbits ?? 0) != 0) {
        return null;
      }

      final keyAlgOidObj = spkiAlg.elements![0];
      if (keyAlgOidObj is! ASN1ObjectIdentifier ||
          keyAlgOidObj.objectIdentifierAsString == null) {
        return null;
      }
      final keyAlgOid = keyAlgOidObj.objectIdentifierAsString!;

      Uint8List? ecPublicKeyBytes;
      String? ecCurveOid;
      BigInt? rsaModulus;
      BigInt? rsaExponent;

      if (keyAlgOid == _oidEcPublicKey && spkiAlg.elements!.length >= 2) {
        final curveObj = spkiAlg.elements![1];
        if (curveObj is ASN1ObjectIdentifier &&
            curveObj.objectIdentifierAsString != null) {
          ecCurveOid = curveObj.objectIdentifierAsString;
          ecPublicKeyBytes = Uint8List.fromList(spkiKeyBits.stringValues!);
        }
      } else if (keyAlgOid == _oidRsaEncryption) {
        final rsaSeq =
            ASN1Parser(Uint8List.fromList(spkiKeyBits.stringValues!))
                .nextObject();
        if (rsaSeq is ASN1Sequence &&
            rsaSeq.elements != null &&
            rsaSeq.elements!.length >= 2 &&
            rsaSeq.elements![0] is ASN1Integer &&
            rsaSeq.elements![1] is ASN1Integer) {
          rsaModulus = (rsaSeq.elements![0] as ASN1Integer).integer;
          rsaExponent = (rsaSeq.elements![1] as ASN1Integer).integer;
        }
      }

      // Parse X.509 v3 extensions ([3] EXPLICIT SEQUENCE OF Extension).
      var hasBasicConstraints = false;
      bool? isCa;
      int? pathLenConstraint;
      var hasKeyUsage = false;
      var keyUsageDigitalSignature = false;
      var keyUsageKeyCertSign = false;
      var keyUsageCrlSign = false;
      final seenExtOids = <String>{};

      for (var i = idx + 6; i < tbsElements.length; i++) {
        final elem = tbsElements[i];
        if (elem.tag == 0xA3) {
          if (x509Version != 2 || elem.valueBytes == null) {
            return null;
          }
          final extParser = ASN1Parser(elem.valueBytes!);
          final extSeq = extParser.nextObject();
          if (extSeq is! ASN1Sequence ||
              extSeq.elements == null ||
              extParser.hasNext()) {
            return null;
          }
          for (final extItem in extSeq.elements!) {
            if (extItem is! ASN1Sequence ||
                extItem.elements == null ||
                extItem.elements!.length < 2 ||
                extItem.elements!.length > 3) {
              return null;
            }
            final extOidObj = extItem.elements![0];
            if (extOidObj is! ASN1ObjectIdentifier ||
                extOidObj.objectIdentifierAsString == null) {
              return null;
            }
            final extOid = extOidObj.objectIdentifierAsString!;
            if (!seenExtOids.add(extOid)) {
              // RFC 5280 §4.2: duplicate extension OIDs are forbidden.
              return null;
            }
            final extValObj = extItem.elements!.last;
            if (extItem.elements!.length == 3 &&
                extItem.elements![1] is! ASN1Boolean) {
              return null;
            }
            if (extValObj is! ASN1OctetString || extValObj.octets == null) {
              return null;
            }

            if (extOid == _oidExtBasicConstraints) {
              final bcParser = ASN1Parser(extValObj.octets!);
              final bcSeq = bcParser.nextObject();
              if (bcSeq is! ASN1Sequence ||
                  bcSeq.elements == null ||
                  bcParser.hasNext()) {
                return null;
              }
              hasBasicConstraints = true;
              var caVal = false;
              int? pathLen;
              var bcIdx = 0;
              if (bcIdx < bcSeq.elements!.length &&
                  bcSeq.elements![bcIdx] is ASN1Boolean) {
                caVal =
                    (bcSeq.elements![bcIdx] as ASN1Boolean).boolValue ??
                        false;
                bcIdx++;
              }
              if (bcIdx < bcSeq.elements!.length) {
                if (bcSeq.elements![bcIdx] is! ASN1Integer) return null;
                final rawPathLen =
                    (bcSeq.elements![bcIdx] as ASN1Integer).integer;
                if (rawPathLen == null || rawPathLen < BigInt.zero) return null;
                pathLen = rawPathLen.toInt();
                bcIdx++;
              }
              if (bcIdx != bcSeq.elements!.length) return null;
              isCa = caVal;
              pathLenConstraint = pathLen;
            } else if (extOid == _oidExtKeyUsage) {
              final kuParser = ASN1Parser(extValObj.octets!);
              final kuObj = kuParser.nextObject();
              if (kuObj is! ASN1BitString ||
                  kuObj.stringValues == null ||
                  kuObj.stringValues!.isEmpty ||
                  kuParser.hasNext()) {
                return null;
              }
              final unused = kuObj.unusedbits ?? 0;
              if (unused < 0 || unused > 7) return null;
              final bytes = kuObj.stringValues!;
              final validBits = bytes.length * 8 - unused;
              bool bitSet(int bitIndex) =>
                  bitIndex < validBits &&
                  (bytes[bitIndex ~/ 8] & (0x80 >> (bitIndex % 8))) != 0;

              hasKeyUsage = true;
              keyUsageDigitalSignature = bitSet(0);
              keyUsageKeyCertSign = bitSet(5);
              keyUsageCrlSign = bitSet(6);
            }
          }
        }
      }

      return _ParsedX509Certificate(
        rawDer: derBytes,
        tbsDer: tbsObj.encodedBytes!,
        issuerDer: issuerObj.encodedBytes!,
        subjectDer: subjectObj.encodedBytes!,
        serialNumberHex: serialNumberHex,
        commonName: commonName,
        notBefore: notBefore.toUtc(),
        notAfter: notAfter.toUtc(),
        signatureAlgorithmOid: sigAlgOid,
        signatureBytes: Uint8List.fromList(sigValObj.stringValues!),
        ecPublicKeyBytes: ecPublicKeyBytes,
        ecCurveOid: ecCurveOid,
        rsaModulus: rsaModulus,
        rsaExponent: rsaExponent,
        hasBasicConstraints: hasBasicConstraints,
        isCa: isCa,
        pathLenConstraint: pathLenConstraint,
        hasKeyUsage: hasKeyUsage,
        keyUsageDigitalSignature: keyUsageDigitalSignature,
        keyUsageKeyCertSign: keyUsageKeyCertSign,
        keyUsageCrlSign: keyUsageCrlSign,
      );
    } catch (_) {
      return null;
    }
  }

  static DateTime? _parseAsn1Time(ASN1Object obj) {
    if (obj is ASN1UtcTime) return obj.time;
    if (obj is ASN1GeneralizedTime) return obj.dateTimeValue;
    return null;
  }

  static const String _oidCommonName = '2.5.4.3';

  static String? _extractCommonName(ASN1Object nameObj) {
    if (nameObj is! ASN1Sequence || nameObj.elements == null) return null;
    for (final rdn in nameObj.elements!) {
      if (rdn is! ASN1Set || rdn.elements == null) continue;
      for (final atv in rdn.elements!) {
        if (atv is! ASN1Sequence ||
            atv.elements == null ||
            atv.elements!.length < 2) {
          continue;
        }
        final oidObj = atv.elements![0];
        if (oidObj is! ASN1ObjectIdentifier ||
            oidObj.objectIdentifierAsString != _oidCommonName) {
          continue;
        }
        final valObj = atv.elements![1];
        if (valObj is ASN1UTF8String) return valObj.utf8StringValue;
        if (valObj is ASN1PrintableString) return valObj.stringValue;
        if (valObj is ASN1IA5String) return valObj.stringValue;
        if (valObj.valueBytes != null) {
          return utf8.decode(valObj.valueBytes!, allowMalformed: true);
        }
      }
    }
    return null;
  }

  static String? _inferIntelPckCaType(String? commonName) {
    if (commonName == null) return null;
    final lower = commonName.toLowerCase();
    if (lower.contains('processor')) return 'processor';
    if (lower.contains('platform')) return 'platform';
    return null;
  }

  static bool _verifyX509CertificateSignature(
    _ParsedX509Certificate cert,
    _ParsedX509Certificate issuer,
  ) {
    if (cert.signatureAlgorithmOid == _oidEcdsaWithSha256 ||
        cert.signatureAlgorithmOid == _oidEcdsaWithSha384) {
      if (issuer.ecPublicKeyBytes == null || issuer.ecCurveOid == null) {
        return false;
      }
      return _verifyX509SignatureWithEcPublicKey(
        cert: cert,
        issuerEcPublicKey: issuer.ecPublicKeyBytes!,
        issuerCurveOid: issuer.ecCurveOid!,
      );
    }
    if (cert.signatureAlgorithmOid == _oidSha256WithRsa &&
        issuer.rsaModulus != null &&
        issuer.rsaExponent != null) {
      return VeniceE2eeCrypto.verifyRsaPkcs1v15Sha256(
        message: cert.tbsDer,
        signature: cert.signatureBytes,
        modulus: issuer.rsaModulus!,
        exponent: issuer.rsaExponent!,
      );
    }
    return false;
  }

  static bool _verifyX509SignatureWithEcPublicKey({
    required _ParsedX509Certificate cert,
    required Uint8List issuerEcPublicKey,
    required String issuerCurveOid,
  }) {
    try {
      final sigParser = ASN1Parser(cert.signatureBytes);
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
      if (cert.signatureAlgorithmOid == _oidEcdsaWithSha256) {
        digest = SHA256Digest();
      } else if (cert.signatureAlgorithmOid == _oidEcdsaWithSha384) {
        digest = SHA384Digest();
      } else {
        return false;
      }

      if (issuerCurveOid == _oidPrime256v1) {
        return VeniceE2eeCrypto.verifyEcdsaP256Signature(
          message: cert.tbsDer,
          r: r,
          s: s,
          publicKey64Or65: issuerEcPublicKey,
          digest: digest,
        );
      }
      if (issuerCurveOid == _oidSecp384r1) {
        return VeniceE2eeCrypto.verifyEcdsaP384Signature(
          message: cert.tbsDer,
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
      return VeniceE2eeCrypto.verifyEcdsaP384RawSignature(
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
      return VeniceE2eeCrypto.verifyEcdsaP256RawSignature(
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
      return VeniceE2eeCrypto.verifyRsaPkcs1v15Sha256(
        message: signingInput,
        signature: signatureBytes,
        modulus: _bytesToBigInt(nBytes),
        exponent: _bytesToBigInt(eBytes),
      );
    }

    return false;
  }

  static Uint8List? _decodeQuoteBytes(String quoteData) {
    final trimmed = quoteData.trim();
    if (trimmed.isEmpty) return null;

    final hexCandidate =
        (trimmed.startsWith('0x') || trimmed.startsWith('0X'))
            ? trimmed.substring(2)
            : trimmed;
    if (hexCandidate.length >= 4 &&
        hexCandidate.length.isEven &&
        (hexCandidate.startsWith('0400') || hexCandidate.startsWith('0500')) &&
        _hexOnlyPattern.hasMatch(hexCandidate)) {
      return VeniceE2eeCrypto.parseHex(hexCandidate);
    }

    try {
      final compact = trimmed.replaceAll(RegExp(r'\s+'), '');
      return base64.decode(base64.normalize(compact));
    } catch (_) {
      return null;
    }
  }

  static NvidiaPayload? _parseNvidiaPayloadString(String raw) {
    try {
      final dynamic decoded = jsonDecode(raw);
      if (decoded is Map<dynamic, dynamic>) {
        return NvidiaPayload.fromJson(_asStringMap(decoded));
      }
      return null;
    } catch (_) {
      return null;
    }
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

  static String _normalizeBaseUrl(String apiUrl) {
    return apiUrl.trim().replaceAll(RegExp(r'/+$'), '');
  }

  static String _normalizeHex(String hex) {
    return hex.trim().toLowerCase().replaceFirst(RegExp(r'^0x'), '');
  }

  static String _sha256Hex(String text) {
    return VeniceE2eeCrypto.bytesToHex(
      VeniceE2eeCrypto.sha256Bytes(Uint8List.fromList(utf8.encode(text))),
    );
  }

  static BigInt _bytesToBigInt(Uint8List bytes) {
    var result = BigInt.zero;
    for (final b in bytes) {
      result = (result << 8) | BigInt.from(b);
    }
    return result;
  }

  static Map<String, String> _authHeaders(String apiKey) {
    return <String, String>{
      'Accept': 'application/json',
      if (apiKey.isNotEmpty) 'Authorization': 'Bearer $apiKey',
    };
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

class _QeVerificationResult {
  final bool qeReportBindingVerified;
  final bool qeReportSignatureVerified;
  final bool pckCertChainVerified;
  final bool certChainSignatureInvalid;
  final String? rootCaFingerprint;
  final List<String> certChainFingerprints;
  final String? qeMrSigner;
  final String? qeMrEnclave;
  final int? qeIsvProdId;
  final int? qeIsvSvn;
  final bool? qeDebugMode;
  final IntelPckChainCrlInfo? pckChainCrlInfo;
  final String? error;

  const _QeVerificationResult({
    required this.qeReportBindingVerified,
    this.qeReportSignatureVerified = false,
    this.pckCertChainVerified = false,
    this.certChainSignatureInvalid = false,
    this.rootCaFingerprint,
    this.certChainFingerprints = const <String>[],
    this.qeMrSigner,
    this.qeMrEnclave,
    this.qeIsvProdId,
    this.qeIsvSvn,
    this.qeDebugMode,
    this.pckChainCrlInfo,
    this.error,
  });
}

class _ParsedX509Certificate {
  final Uint8List rawDer;
  final Uint8List tbsDer;
  final Uint8List issuerDer;
  final Uint8List subjectDer;
  final String? serialNumberHex;
  final String? commonName;
  final DateTime notBefore;
  final DateTime notAfter;
  final String signatureAlgorithmOid;
  final Uint8List signatureBytes;
  final Uint8List? ecPublicKeyBytes;
  final String? ecCurveOid;
  final BigInt? rsaModulus;
  final BigInt? rsaExponent;
  final bool hasBasicConstraints;
  final bool? isCa;
  final int? pathLenConstraint;
  final bool hasKeyUsage;
  final bool keyUsageDigitalSignature;
  final bool keyUsageKeyCertSign;
  final bool keyUsageCrlSign;

  const _ParsedX509Certificate({
    required this.rawDer,
    required this.tbsDer,
    required this.issuerDer,
    required this.subjectDer,
    this.serialNumberHex,
    this.commonName,
    required this.notBefore,
    required this.notAfter,
    required this.signatureAlgorithmOid,
    required this.signatureBytes,
    this.ecPublicKeyBytes,
    this.ecCurveOid,
    this.rsaModulus,
    this.rsaExponent,
    this.hasBasicConstraints = false,
    this.isCa,
    this.pathLenConstraint,
    this.hasKeyUsage = false,
    this.keyUsageDigitalSignature = false,
    this.keyUsageKeyCertSign = false,
    this.keyUsageCrlSign = false,
  });
}

class _VeniceSignatureProxyContext {
  final String? reportedRequestId;
  final String? upstreamModel;
  final String? teeProvider;
  final String? receiptRequestHash;
  final String? receiptResponseHash;

  const _VeniceSignatureProxyContext({
    this.reportedRequestId,
    this.upstreamModel,
    this.teeProvider,
    this.receiptRequestHash,
    this.receiptResponseHash,
  });
}
