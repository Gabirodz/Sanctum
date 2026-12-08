import 'dart:async';

import 'package:dio/dio.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';

const defaultVoiceRequestTimeout = Duration(seconds: 30);

enum VoiceAdapterErrorKind {
  configuration,
  cancelled,
  timeout,
  unavailable,
  service,
}

class VoiceAdapterException implements Exception {
  const VoiceAdapterException(this.kind, this.message, {this.cause});

  final VoiceAdapterErrorKind kind;
  final String message;
  final Object? cause;

  @override
  String toString() => message;
}

Options voiceRequestOptions({
  Map<String, Object?>? headers,
  ResponseType? responseType,
  Duration timeout = defaultVoiceRequestTimeout,
  String? contentType,
}) {
  return Options(
    headers: headers,
    responseType: responseType,
    contentType: contentType,
    sendTimeout: timeout,
    receiveTimeout: timeout,
  );
}

VoiceAdapterException normalizeVoiceAdapterError(
  Object error, {
  String operation = 'Voice request',
}) {
  if (error is VoiceAdapterException) return error;
  if (error is DioException) {
    final inner = error.error;
    if (inner is CleartextHttpBlockedException) {
      return VoiceAdapterException(
        VoiceAdapterErrorKind.configuration,
        inner.message,
        cause: error,
      );
    }
    if (inner is AiDataSharingConsentRequiredException) {
      return VoiceAdapterException(
        VoiceAdapterErrorKind.configuration,
        error.message ??
            'Remote AI data sharing is disabled. Enable it in Settings > Privacy.',
        cause: error,
      );
    }
    if (CancelToken.isCancel(error) || error.type == DioExceptionType.cancel) {
      return VoiceAdapterException(
        VoiceAdapterErrorKind.cancelled,
        '$operation cancelled',
        cause: error,
      );
    }
    if (error.type == DioExceptionType.connectionTimeout ||
        error.type == DioExceptionType.sendTimeout ||
        error.type == DioExceptionType.receiveTimeout) {
      return VoiceAdapterException(
        VoiceAdapterErrorKind.timeout,
        '$operation timed out',
        cause: error,
      );
    }
    return VoiceAdapterException(
      VoiceAdapterErrorKind.service,
      '$operation failed: ${error.message ?? error.type.name}',
      cause: error,
    );
  }
  if (error is TimeoutException) {
    return VoiceAdapterException(
      VoiceAdapterErrorKind.timeout,
      '$operation timed out',
      cause: error,
    );
  }
  return VoiceAdapterException(
    VoiceAdapterErrorKind.service,
    '$operation failed: $error',
    cause: error,
  );
}
