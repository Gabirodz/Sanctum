import 'dart:async';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/painting.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';

/// Hardened [ImageProvider] for untrusted remote images (S5, S21).
///
/// Enforces:
/// - `https://` scheme only (blocks `http://`, `file://`, `content://`, etc.)
/// - Public destination only via DNS verification (blocks loopback, RFC1918,
///   CGNAT, link-local / cloud metadata `169.254.169.254`, ULA, and multicast)
/// - `followRedirects = false` (prevents 30x redirects to cleartext or private hosts)
/// - Streaming byte-count cap ([maxBytes], default 15 MiB)
/// - Memory-only fetch (avoids leaving plaintext remote images in disk caches)
@immutable
class SafeNetworkImageProvider extends ImageProvider<SafeNetworkImageProvider> {
  static const int defaultMaxBytes = 15 * 1024 * 1024;
  static const Duration defaultTimeout = Duration(seconds: 20);

  /// Capability id written to the external-call audit log (N-8).
  static const String auditCapabilityId = 'remote_image';

  /// Audit sink for remote image fetches (N-8). Set by the vault gate while a
  /// session is unlocked and cleared on lock, so image loads appear in the
  /// same external-call log as API traffic. Only the host is recorded.
  static ExternalCallAuditRepository? auditSink;

  final String url;
  final double scale;
  final int maxBytes;
  final Duration timeout;
  final Map<String, String>? headers;
  final HttpClient? httpClient;
  final Future<List<InternetAddress>> Function(String host)? dnsLookup;

  const SafeNetworkImageProvider(
    this.url, {
    this.scale = 1.0,
    this.maxBytes = defaultMaxBytes,
    this.timeout = defaultTimeout,
    this.headers,
    this.httpClient,
    this.dnsLookup,
  });

  @override
  Future<SafeNetworkImageProvider> obtainKey(
    ImageConfiguration configuration,
  ) {
    return SynchronousFuture<SafeNetworkImageProvider>(this);
  }

  @override
  ImageStreamCompleter loadImage(
    SafeNetworkImageProvider key,
    ImageDecoderCallback decode,
  ) {
    final chunkEvents = StreamController<ImageChunkEvent>();

    return MultiFrameImageStreamCompleter(
      codec: _loadAsync(key, chunkEvents, decode),
      chunkEvents: chunkEvents.stream,
      scale: key.scale,
      debugLabel: key.url,
      informationCollector: () => <DiagnosticsNode>[
        DiagnosticsProperty<ImageProvider>('Image provider', this),
        DiagnosticsProperty<SafeNetworkImageProvider>('Image key', key),
      ],
    );
  }

  Future<ui.Codec> _loadAsync(
    SafeNetworkImageProvider key,
    StreamController<ImageChunkEvent> chunkEvents,
    ImageDecoderCallback decode,
  ) async {
    try {
      final bytes = await fetchValidatedBytes();
      chunkEvents.add(
        ImageChunkEvent(
          cumulativeBytesLoaded: bytes.length,
          expectedTotalBytes: bytes.length,
        ),
      );
      final buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
      return await decode(buffer);
    } catch (_) {
      scheduleMicrotask(() {
        PaintingBinding.instance.imageCache.evict(key);
      });
      rethrow;
    } finally {
      await chunkEvents.close();
    }
  }

  /// Fetches and validates remote image bytes via [EndpointSecurityPolicy].
  ///
  /// Rejects invalid URLs, non-HTTPS schemes, private/local hosts or DNS
  /// answers, HTTP redirects, oversized payloads, non-200 statuses, and empty
  /// bodies.
  Future<Uint8List> fetchValidatedBytes() async {
    final trimmed = url.trim();
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !uri.hasScheme || uri.host.trim().isEmpty) {
      throw const UnsafeRemoteUrlException('Invalid remote image URL.');
    }

    final validation = EndpointSecurityPolicy.validatePublicHttpsUrl(uri);
    if (!validation.allowed) {
      throw UnsafeRemoteUrlException(
        validation.errorMessage ?? 'Blocked unsafe remote image URL.',
      );
    }

    final stopwatch = Stopwatch()..start();
    final ({Uint8List bytes, String? contentType, int statusCode}) result;
    try {
      result = await EndpointSecurityPolicy.fetchPublicHttpsBytes(
        uri,
        maxBytes: maxBytes,
        timeout: timeout,
        headers: headers,
        httpClient: httpClient,
        dnsLookup: dnsLookup,
      );
    } catch (_) {
      await _recordAudit(uri, ExternalCallOutcome.failed, null, stopwatch);
      rethrow;
    }
    await _recordAudit(
      uri,
      result.statusCode == HttpStatus.ok && result.bytes.isNotEmpty
          ? ExternalCallOutcome.succeeded
          : ExternalCallOutcome.failed,
      result.statusCode,
      stopwatch,
    );

    if (result.statusCode != HttpStatus.ok) {
      throw NetworkImageLoadException(
        statusCode: result.statusCode,
        uri: uri,
      );
    }
    if (result.bytes.isEmpty) {
      throw const UnsafeRemoteUrlException('Remote image response was empty.');
    }
    return result.bytes;
  }

  static Future<void> _recordAudit(
    Uri uri,
    ExternalCallOutcome outcome,
    int? statusCode,
    Stopwatch stopwatch,
  ) async {
    final sink = auditSink;
    if (sink == null) return;
    try {
      await sink.record(ExternalCallAuditRecord.forRequest(
        requestUri: uri,
        capabilityId: auditCapabilityId,
        dataTypes: const {ExternalDataType.metadata},
        outcome: outcome,
        costAttribution: ExternalCostAttribution.noExternalCharge,
        statusCode: statusCode,
        durationMilliseconds: stopwatch.elapsedMilliseconds,
      ));
    } catch (_) {
      // Auditing must never break image rendering.
    }
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is SafeNetworkImageProvider &&
        other.url == url &&
        other.scale == scale &&
        other.maxBytes == maxBytes &&
        mapEquals(other.headers, headers);
  }

  @override
  int get hashCode => Object.hash(
        url,
        scale,
        maxBytes,
        headers == null
            ? null
            : Object.hashAllUnordered(
                headers!.entries.map((e) => Object.hash(e.key, e.value)),
              ),
      );

  @override
  String toString() =>
      '${objectRuntimeType(this, 'SafeNetworkImageProvider')}("$url", scale: $scale)';
}
