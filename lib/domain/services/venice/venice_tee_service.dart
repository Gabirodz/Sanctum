import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:dio/dio.dart';
import 'package:native_tavern/domain/services/tee/tee_http.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';
import 'package:native_tavern/domain/services/tee/intel_tdx_quote_verifier.dart';
import 'package:native_tavern/domain/services/tee/nvidia_nras_service.dart';
import 'package:native_tavern/domain/services/venice/venice_e2ee_crypto.dart';

/// Venice AI TEE remote attestation, Intel TDX quote parsing & local
/// cryptographic verification, strict E2EE attestation policy evaluation,
/// response signature verification, and NVIDIA NRAS JWKS-verified GPU
/// attestation.
class VeniceTeeService {
  const VeniceTeeService();

  static const String nrasAttestUrl = NvidiaNrasService.nrasAttestUrl;
  static const String nrasJwksUrl = NvidiaNrasService.nrasJwksUrl;

  static const String intelSgxRootCaSha256Fingerprint =
      IntelTdxQuoteVerifier.intelSgxRootCaSha256Fingerprint;
  static const String intelSgxRootCaPublicKeyHex =
      IntelTdxQuoteVerifier.intelSgxRootCaPublicKeyHex;
  static const Set<String> defaultTrustedIntelRootFingerprints =
      IntelTdxQuoteVerifier.defaultTrustedIntelRootFingerprints;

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

  static const String expectedNrasIssuer = NvidiaNrasService.expectedNrasIssuer;

  static const int tdxTeeType = IntelTdxQuoteVerifier.tdxTeeType;
  static const int _tdxCertDataTypeQeReport =
      IntelTdxQuoteVerifier.qeReportCertDataType;

  /// Checks whether TDX debug mode is enabled in [tdAttributes].
  /// Malformed attributes are fail-closed and treated as debug mode.
  static bool isTdDebugMode(String tdAttributes) =>
      ParsedTdxQuote.hasDebugAttributes(tdAttributes);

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
  }) =>
      IntelTdxQuoteVerifier.parseTdxQuote(
        quoteData,
        trustedRootFingerprints: trustedRootFingerprints,
        verificationTime: verificationTime,
      );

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
    CancelToken? cancelToken,
  }) async {
    final baseUrl = _normalizeBaseUrl(apiUrl);
    final body = await getTeeJson(
      dio,
      '$baseUrl/models',
      maxBytes: 4 * 1024 * 1024,
      headers: _authHeaders(apiKey),
      cancelToken: cancelToken,
    );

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
    CancelToken? cancelToken,
  }) async {
    final baseUrl = _normalizeBaseUrl(apiUrl);
    final clientNonce = VeniceE2eeCrypto.generateSecureNonceHex(32);

    final rawData = await getTeeJson(
      dio,
      '$baseUrl/tee/attestation',
      maxBytes: 2 * 1024 * 1024,
      queryParameters: <String, dynamic>{
        'model': modelId,
        'nonce': clientNonce,
      },
      headers: _authHeaders(apiKey),
      cancelToken: cancelToken,
    );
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
    CancelToken? cancelToken,
  }) {
    return _fetchAndVerifyCompletionSignature(
      dio,
      apiUrl: apiUrl,
      apiKey: apiKey,
      modelId: modelId,
      requestId: requestId,
      expectedSigningAddress: expectedSigningAddress,
      cancelToken: cancelToken,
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
    CancelToken? cancelToken,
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
      final rawData = await getTeeJson(
        dio,
        '$baseUrl/tee/signature',
        maxBytes: 256 * 1024,
        cancelToken: cancelToken,
        queryParameters: <String, dynamic>{
          'request_id': requestId,
          'model': modelId,
        },
        headers: _authHeaders(apiKey),
      );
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
  }) =>
      NvidiaNrasService.verify(
        dio,
        payload,
        clientNonce: clientNonce,
        jwksUrl: jwksUrl,
        verificationTime: verificationTime,
      );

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
