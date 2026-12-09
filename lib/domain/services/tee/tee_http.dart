import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';

const teeResponseIdleTimeout = Duration(seconds: 30);
const teeMaxInferenceBytes = 16 * 1024 * 1024;

Stream<Uint8List> boundedTeeResponse(
  Stream<Uint8List> input, {
  required int maxBytes,
  Duration idleTimeout = teeResponseIdleTimeout,
}) async* {
  final chunks = StreamIterator(input);
  var received = 0;
  var reachedEnd = false;
  try {
    // Time each read so stream completion stays in the caller's async zone.
    while (await chunks.moveNext().timeout(idleTimeout)) {
      final chunk = chunks.current;
      received += chunk.length;
      if (received > maxBytes) {
        throw const FormatException('TEE response exceeded the size limit.');
      }
      yield chunk;
    }
    reachedEnd = true;
  } finally {
    if (!reachedEnd) await chunks.cancel();
  }
}

Future<Object?> getTeeJson(
  Dio dio,
  String url, {
  required int maxBytes,
  Map<String, dynamic>? headers,
  Map<String, dynamic>? queryParameters,
  CancelToken? cancelToken,
}) async {
  if (cancelToken?.cancelError case final error?) throw error;
  final requestToken = CancelToken();
  var active = true;
  var timedOut = false;
  cancelToken?.whenCancel.then((_) {
    if (active) requestToken.cancel();
  });
  final deadline = Timer(teeResponseIdleTimeout, () {
    if (active && !(cancelToken?.isCancelled ?? false)) {
      timedOut = true;
      requestToken.cancel();
    }
  });
  try {
    final response = await dio.get<ResponseBody>(
      url,
      queryParameters: queryParameters,
      options: Options(
        headers: headers,
        followRedirects: false,
        responseType: ResponseType.stream,
        receiveDataWhenStatusError: false,
        receiveTimeout: teeResponseIdleTimeout,
      ),
      cancelToken: requestToken,
    );
    final body = response.data;
    if (body == null) throw const FormatException('Missing TEE response.');
    final bytes = BytesBuilder(copy: false);
    await for (final chunk
        in boundedTeeResponse(body.stream, maxBytes: maxBytes)) {
      bytes.add(chunk);
    }
    return jsonDecode(utf8.decode(bytes.takeBytes()));
  } on DioException catch (error) {
    if (timedOut && !(cancelToken?.isCancelled ?? false)) {
      throw DioException.receiveTimeout(
        timeout: teeResponseIdleTimeout,
        requestOptions: error.requestOptions,
      );
    }
    rethrow;
  } on FormatException {
    throw const FormatException('Invalid or oversized TEE JSON response.');
  } finally {
    active = false;
    deadline.cancel();
    if (!requestToken.isCancelled) requestToken.cancel();
  }
}
