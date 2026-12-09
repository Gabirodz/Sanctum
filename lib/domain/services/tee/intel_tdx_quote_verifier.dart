import 'dart:convert';
import 'dart:typed_data';

import 'package:native_tavern/domain/models/tee_attestation.dart';
import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart';

import 'tee_attestation_crypto.dart';

/// Parses Intel TDX quotes and verifies their signatures and PCK chains.
class IntelTdxQuoteVerifier {
  IntelTdxQuoteVerifier._();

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

  static const int tdxTeeType = 0x81;
  static const int _tdxAttestationKeyTypeEcdsaP256 = 2;
  static const int _tdxCertDataTypePckCertChain = 5;
  static const int qeReportCertDataType = 6;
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

  static const String _oidEcPublicKey = '1.2.840.10045.2.1';
  static const String _oidPrime256v1 = '1.2.840.10045.3.1.7';
  static const String _oidSecp384r1 = '1.3.132.0.34';
  static const String _oidEcdsaWithSha256 = '1.2.840.10045.4.3.2';
  static const String _oidEcdsaWithSha384 = '1.2.840.10045.4.3.3';
  static const String _oidRsaEncryption = '1.2.840.113549.1.1.1';
  static const String _oidSha256WithRsa = '1.2.840.113549.1.1.11';
  static const String _oidExtKeyUsage = '2.5.29.15';
  static const String _oidExtBasicConstraints = '2.5.29.19';

  static final RegExp _hexOnlyPattern = RegExp(r'^[0-9a-fA-F]+$');
  static final RegExp _pemCertPattern = RegExp(
    r'-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----',
  );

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

    final hasQuoteSignature =
        ecdsaSigBytes.any((b) => b != 0) && attPubKeyBytes.any((b) => b != 0);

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
      final sigValid = TeeAttestationCrypto.verifyEcdsaP256RawSignature(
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
    if (certDataType == qeReportCertDataType) {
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
      return TeeAttestationCrypto.bytesToHex(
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
      ecdsaSignature: TeeAttestationCrypto.bytesToHex(ecdsaSigBytes),
      attestationPublicKey: TeeAttestationCrypto.bytesToHex(attPubKeyBytes),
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
    final qeDebugMode =
        (qeReport[_qeAttributesOffset] & _sgxAttributesDebugFlag) != 0;
    final qeMrEnclave = TeeAttestationCrypto.bytesToHex(
      qeReport.sublist(_qeMrEnclaveOffset, _qeMrEnclaveOffset + 32),
    );
    final qeMrSigner = TeeAttestationCrypto.bytesToHex(
      qeReport.sublist(_qeMrSignerOffset, _qeMrSignerOffset + 32),
    );
    final qeIsvProdId =
        qeReportView.getUint16(_qeIsvProdIdOffset, Endian.little);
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
    final expectedHash = TeeAttestationCrypto.sha256Bytes(bindingInput);
    final actualQeReportDataHash = Uint8List.fromList(
      qeReport.sublist(_qeReportDataOffset, _qeReportDataOffset + 32),
    );
    final bindingOk = TeeAttestationCrypto.constantTimeEquals(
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
        (c) => TeeAttestationCrypto.bytesToHex(
          TeeAttestationCrypto.sha256Bytes(c.rawDer),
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
        error:
            'Leaf PCK certificate does not contain a valid P-256 public key.',
      );
    }
    final qeSigValid = TeeAttestationCrypto.verifyEcdsaP256RawSignature(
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
    final normalizedTrustedRoots =
        (trustedRootFingerprints ?? defaultTrustedIntelRootFingerprints)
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
      if (!TeeAttestationCrypto.constantTimeEquals(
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

    final topIsSelfIssued = TeeAttestationCrypto.constantTimeEquals(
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
      final intelRootPub =
          TeeAttestationCrypto.parseHex(intelSgxRootCaPublicKeyHex)!;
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
      chainError =
          'One or more certificates in the PCK chain are expired or not yet valid.';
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
            intermediateCanSignCrl: !intermediateCert.hasKeyUsage ||
                intermediateCert.keyUsageCrlSign,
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
        final rsaSeq = ASN1Parser(Uint8List.fromList(spkiKeyBits.stringValues!))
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
                    (bcSeq.elements![bcIdx] as ASN1Boolean).boolValue ?? false;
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
      return TeeAttestationCrypto.verifyRsaPkcs1v15Sha256(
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
        return TeeAttestationCrypto.verifyEcdsaP256Signature(
          message: cert.tbsDer,
          r: r,
          s: s,
          publicKey64Or65: issuerEcPublicKey,
          digest: digest,
        );
      }
      if (issuerCurveOid == _oidSecp384r1) {
        return TeeAttestationCrypto.verifyEcdsaP384Signature(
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

  static Uint8List? _decodeQuoteBytes(String quoteData) {
    final trimmed = quoteData.trim();
    if (trimmed.isEmpty) return null;

    final hexCandidate = (trimmed.startsWith('0x') || trimmed.startsWith('0X'))
        ? trimmed.substring(2)
        : trimmed;
    if (hexCandidate.length >= 4 &&
        hexCandidate.length.isEven &&
        (hexCandidate.startsWith('0400') || hexCandidate.startsWith('0500')) &&
        _hexOnlyPattern.hasMatch(hexCandidate)) {
      return TeeAttestationCrypto.parseHex(hexCandidate);
    }

    try {
      final compact = trimmed.replaceAll(RegExp(r'\s+'), '');
      return base64.decode(base64.normalize(compact));
    } catch (_) {
      return null;
    }
  }

  static String _normalizeHex(String hex) {
    return hex.trim().toLowerCase().replaceFirst(RegExp(r'^0x'), '');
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
