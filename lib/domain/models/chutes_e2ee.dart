import 'package:native_tavern/domain/models/tee_attestation.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart'
    show VeniceTofuCheckResult;

class ChutesE2eeSecurityException implements Exception {
  final String code;
  final String message;

  const ChutesE2eeSecurityException(this.code, this.message);

  @override
  String toString() => message;
}

class ChutesModelCapabilities {
  final String id;
  final String chuteId;
  final int? contextLength;

  const ChutesModelCapabilities(this.id, this.chuteId, this.contextLength);
}

class ChutesAttestation {
  final String endpoint;
  final String modelId;
  final String chuteId;
  final String instanceId;
  final ParsedTdxQuote quote;
  final DateTime checkedAt;
  final DateTime crlNextUpdate;
  final NvidiaPayload? gpuEvidence;
  final VeniceTofuCheckResult pin;

  const ChutesAttestation({
    required this.endpoint,
    required this.modelId,
    required this.chuteId,
    required this.instanceId,
    required this.quote,
    required this.checkedAt,
    required this.crlNextUpdate,
    required this.gpuEvidence,
    required this.pin,
  });
}

enum ChutesSecurityStatus { idle, verifying, attested, verified, failed }

class ChutesSecurityState {
  final ChutesSecurityStatus status;
  final ChutesAttestation? attestation;
  final NvidiaNrasVerificationResult? gpu;
  final String? error;

  const ChutesSecurityState({
    this.status = ChutesSecurityStatus.idle,
    this.attestation,
    this.gpu,
    this.error,
  });
}
