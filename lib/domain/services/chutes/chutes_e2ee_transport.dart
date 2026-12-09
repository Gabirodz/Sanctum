import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart'
    show SecretBoxAuthenticationError;
import 'package:dio/dio.dart';
import 'package:native_tavern/domain/models/chutes_e2ee.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart'
    show VeniceTofuPinStatus;
import 'package:native_tavern/domain/services/tee/tee_http.dart';

import 'chutes_e2ee_crypto.dart';
import 'chutes_instance_pool.dart';
import 'chutes_tee_service.dart';

class ChutesE2eeTransport {
  // Allow time for model startup, queue wait, and prompt processing on inference.
  static const _inferenceReceiveTimeout = Duration(minutes: 3);
  static const _inferenceTimeoutError = ChutesE2eeSecurityException(
    'chutes_inference_timeout',
    'Timed out waiting for encrypted reply data from Chutes (3 minutes).',
  );

  final Dio _dio;
  final ChutesTeeService tee;
  final DateTime Function() _now;
  final ChutesInstancePool _pool;
  final _catalogs =
      <(String, String), (DateTime, List<ChutesModelCapabilities>)>{};

  ChutesE2eeTransport(this._dio, this.tee, this._now)
      : _pool = ChutesInstancePool(_dio, _now);

  Future<List<ChutesModelCapabilities>> models(
    ChutesEndpoints endpoints,
    String apiKey, {
    bool refresh = true,
    CancelToken? cancelToken,
  }) async {
    if (apiKey.trim().isEmpty) {
      throw const ChutesE2eeSecurityException(
        'missing_api_key',
        'A Chutes API key is required.',
      );
    }
    final key = (endpoints.catalog, apiKey);
    final cached = _catalogs[key];
    final now = _now();
    if (!refresh && cached != null && now.isBefore(cached.$1)) return cached.$2;
    final models = List<ChutesModelCapabilities>.unmodifiable(
      await tee.models(endpoints, apiKey, cancelToken: cancelToken),
    );
    _catalogs[key] = (now.add(const Duration(seconds: 60)), models);
    return models;
  }

  Future<ChutesAttestation> verify({
    required ChutesEndpoints endpoints,
    required String apiKey,
    required String modelId,
    CancelToken? cancelToken,
  }) async {
    final (_, evidence) =
        await _verifyLease(endpoints, apiKey, modelId, cancelToken);
    return evidence;
  }

  void clear() {
    _catalogs.clear();
    _pool.clear();
  }

  Future<(ChutesInstanceLease, ChutesAttestation)> _verifyLease(
    ChutesEndpoints endpoints,
    String apiKey,
    String modelId,
    CancelToken? token,
  ) async {
    final catalog =
        await models(endpoints, apiKey, refresh: false, cancelToken: token);
    for (final model in catalog) {
      if (model.id != modelId) continue;
      for (var attempt = 0; attempt < 2; attempt++) {
        if (token?.cancelError case final error?) throw error;
        final lease = await _pool.acquire(
          endpoint: endpoints.control,
          apiKey: apiKey,
          chuteId: model.chuteId,
          cancelToken: token,
        );
        final evidence = await tee.attest(
          endpoints: endpoints,
          apiKey: apiKey,
          model: model,
          lease: lease,
          cancelToken: token,
        );
        if (evidence.pin.status == VeniceTofuPinStatus.changed ||
            lease.expiresAt.isAfter(_now())) {
          return (lease, evidence);
        }
      }
      throw const ChutesE2eeSecurityException(
        'expired_lease',
        'The Chutes invocation nonce expired during verification.',
      );
    }
    throw const ChutesE2eeSecurityException(
      'chutes_model_not_tee',
      'This model is unavailable for confidential Chutes inference.',
    );
  }

  static void validateTextMessages(List<Map<String, dynamic>> messages) {
    const roles = {'system', 'user', 'assistant'};
    if (messages.isEmpty ||
        messages.any((message) =>
            !roles.contains(message['role']) ||
            message['content'] is! String ||
            message.containsKey('tool_calls') ||
            message.containsKey('function_call'))) {
      throw const ChutesE2eeSecurityException(
        'unsupported_messages',
        'Chutes E2EE supports text-only system, user, and assistant messages.',
      );
    }
  }

  Stream<Map<String, dynamic>> invoke({
    required ChutesEndpoints endpoints,
    required String apiKey,
    required String modelId,
    required Map<String, dynamic> payload,
    required bool stream,
    required CancelToken cancelToken,
    required void Function(ChutesAttestation) onAttestation,
  }) async* {
    final (lease, evidence) =
        await _verifyLease(endpoints, apiKey, modelId, cancelToken);
    onAttestation(evidence);
    if (evidence.pin.status == VeniceTofuPinStatus.changed) {
      throw const ChutesE2eeSecurityException(
        'enclave_code_changed',
        'The Chutes enclave measurements changed. Review the new fingerprint before sending.',
      );
    }

    final session = ChutesE2eeSession();
    try {
      final body = await session.sealRequest(payload, lease.publicKey);
      final now = _now();
      if (!lease.expiresAt.isAfter(now) ||
          !evidence.crlNextUpdate.isAfter(now) ||
          now.isBefore(evidence.checkedAt) ||
          now.difference(evidence.checkedAt) >= const Duration(seconds: 60)) {
        throw const ChutesE2eeSecurityException(
          'expired_lease',
          'The Chutes nonce or attestation expired before the request could be sent.',
        );
      }
      final response = await _dio.post<ResponseBody>(
        '${endpoints.control}/e2e/invoke',
        data: body,
        options: Options(
          responseType: ResponseType.stream,
          contentType: 'application/octet-stream',
          followRedirects: false,
          receiveDataWhenStatusError: false,
          receiveTimeout: _inferenceReceiveTimeout,
          sendTimeout: teeResponseIdleTimeout,
          headers: {
            'Authorization': 'Bearer $apiKey',
            'X-Chute-Id': evidence.chuteId,
            'X-Instance-Id': lease.instanceId,
            'X-E2E-Nonce': lease.nonce,
            'X-E2E-Stream': '$stream',
            'X-E2E-Path': '/v1/chat/completions',
          },
        ),
        cancelToken: cancelToken,
      );
      final bodyStream = response.data?.stream;
      if (bodyStream == null) {
        throw const FormatException('Missing encrypted response');
      }
      final encrypted = boundedTeeResponse(
        bodyStream,
        maxBytes: chutesMaxResponseBytes,
        idleTimeout: _inferenceReceiveTimeout,
      );

      if (stream) {
        await for (final event in _decryptStream(encrypted, session)) {
          yield event;
        }
      } else {
        final bytes = BytesBuilder();
        await for (final chunk in encrypted) {
          bytes.add(chunk);
        }
        yield await session.openResponse(bytes.takeBytes());
      }
    } on DioException catch (error) {
      if (error.type == DioExceptionType.receiveTimeout) {
        throw _inferenceTimeoutError;
      }
      if (error.response?.statusCode == 401 ||
          error.response?.statusCode == 403 ||
          error.response?.statusCode == 409) {
        clear();
      }
      rethrow;
    } on TimeoutException {
      throw _inferenceTimeoutError;
    } on SecretBoxAuthenticationError {
      throw const ChutesE2eeSecurityException(
        'authentication_failed',
        'An encrypted Chutes response failed authentication.',
      );
    } on FormatException {
      throw const ChutesE2eeSecurityException(
        'invalid_response',
        'Chutes returned a malformed or unexpected encrypted response.',
      );
    } on ArgumentError {
      throw const ChutesE2eeSecurityException(
        'invalid_encryption_parameters',
        'Chutes returned invalid encryption parameters.',
      );
    } finally {
      session.dispose();
    }
  }

  Stream<Map<String, dynamic>> _decryptStream(
    Stream<Uint8List> input,
    ChutesE2eeSession session,
  ) async* {
    ChutesStreamDecryptor? decryptor;
    var finished = false;
    try {
      await for (final line in _lines(input)) {
        if (line.isEmpty || line.startsWith(':')) continue;
        if (!line.startsWith('data:')) {
          throw const FormatException('Invalid SSE frame');
        }
        final data = line.substring(5).trim();
        if (data == '[DONE]') {
          if (decryptor == null || !finished) {
            throw const FormatException(
                'Stream completed without authenticated termination');
          }
          return;
        }

        final envelope = decodeChutesObject(data);
        if (envelope.length != 1) {
          throw const FormatException('Invalid SSE envelope');
        }
        if (envelope['e2e_error'] != null) {
          throw const ChutesE2eeSecurityException(
            'enclave_error',
            'The Chutes enclave could not complete the encrypted request.',
          );
        }
        if (envelope['usage'] is Map<String, dynamic>) continue;
        final init = envelope['e2e_init'];
        if (init is String && decryptor == null) {
          decryptor = session.openStream(base64Decode(init));
          continue;
        }
        final frame = envelope['e2e'];
        if (decryptor == null || frame is! String) {
          throw const FormatException(
              'Unexpected plaintext or out-of-order SSE frame');
        }
        final plaintext = await decryptor.decrypt(base64Decode(frame));
        // The enclave can encrypt SSE separators and keep-alive comments
        // alongside completion events, including in their own envelopes.
        for (final innerLine in const LineSplitter().convert(plaintext)) {
          if (innerLine.trim().isEmpty || innerLine.startsWith(':')) continue;
          if (!innerLine.startsWith('data:')) {
            throw const FormatException('Invalid encrypted SSE payload');
          }
          final innerData = innerLine.substring(5).trim();
          if (innerData.isEmpty) continue;
          if (innerData == '[DONE]') {
            if (!finished) {
              throw const FormatException(
                  'Stream completed without authenticated termination');
            }
            return;
          }
          final event = decodeChutesObject(innerData);
          final choices = event['choices'];
          if (choices is! List<dynamic> ||
              (finished && choices.isNotEmpty) ||
              choices.length > 1 ||
              choices.any((choice) => choice is! Map<String, dynamic>)) {
            throw const FormatException('Invalid encrypted completion event');
          }
          if (choices.any((choice) =>
              (choice as Map<String, dynamic>)['finish_reason'] is String)) {
            finished = true;
          }
          yield event;
        }
      }
      throw const FormatException('Incomplete encrypted Chutes stream');
    } finally {
      decryptor?.dispose();
    }
  }

  Stream<String> _lines(Stream<Uint8List> input) async* {
    final pending = BytesBuilder();
    await for (final chunk in input) {
      var start = 0;
      for (var i = 0; i < chunk.length; i++) {
        if (chunk[i] != 10) continue;
        pending.add(Uint8List.sublistView(chunk, start, i));
        yield utf8.decode(pending.takeBytes()).trimRight();
        start = i + 1;
      }
      pending.add(Uint8List.sublistView(chunk, start));
    }
    if (pending.isNotEmpty) yield utf8.decode(pending.takeBytes()).trimRight();
  }
}
