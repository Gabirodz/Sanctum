import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import 'package:dio/dio.dart';
import 'package:native_tavern/domain/models/chutes_e2ee.dart';
import 'package:native_tavern/domain/services/tee/tee_http.dart';

final _routingId = RegExp(r'^[A-Za-z0-9_-]{1,128}$');

bool isChutesRoutingId(Object? value) =>
    value is String && _routingId.hasMatch(value);

Map<String, String> chutesAuthHeaders(String apiKey) =>
    {'Authorization': 'Bearer $apiKey'};

class ChutesInstanceLease {
  final String instanceId;
  final String publicKeyBase64;
  final Uint8List publicKey;
  final String nonce;
  final DateTime expiresAt;

  const ChutesInstanceLease({
    required this.instanceId,
    required this.publicKeyBase64,
    required this.publicKey,
    required this.nonce,
    required this.expiresAt,
  });
}

class ChutesInstancePool {
  static const _refreshMargin = Duration(seconds: 10);
  static const _maxNonceLifetime = Duration(seconds: 60);
  final Dio _dio;
  final DateTime Function() _now;
  final _entries = <(String, String, String), _NoncePool>{};

  ChutesInstancePool(this._dio, this._now);

  Future<ChutesInstanceLease> acquire({
    required String endpoint,
    required String apiKey,
    required String chuteId,
    CancelToken? cancelToken,
  }) async {
    final entry = _entries.putIfAbsent(
      (endpoint, apiKey, chuteId),
      _NoncePool.new,
    );
    // Every removal is synchronous, including after a shared refresh.
    for (var attempt = 0; attempt < 2; attempt++) {
      if (cancelToken?.cancelError case final error?) throw error;
      final available = entry.take(_now().add(_refreshMargin));
      if (available != null) return available;
      final refresh = entry.refresh ??= _NonceRefresh();
      if (refresh.waiters++ == 0) {
        refresh.done = _fetch(endpoint, apiKey, chuteId, entry, refresh.token);
      }
      try {
        await Future.any<void>([
          refresh.done,
          if (cancelToken != null)
            cancelToken.whenCancel.then<void>((error) => throw error),
        ]);
      } finally {
        if (--refresh.waiters == 0) {
          if (identical(entry.refresh, refresh)) entry.refresh = null;
          if (!refresh.token.isCancelled) refresh.token.cancel();
        }
      }
      if (cancelToken?.cancelError case final error?) throw error;
      final lease = entry.take(_now().add(_refreshMargin));
      if (lease != null) return lease;
    }
    throw const ChutesE2eeSecurityException(
      'no_e2e_instances',
      'Chutes did not return an available encrypted instance and nonce.',
    );
  }

  void clear() {
    for (final entry in _entries.values) {
      entry.refresh?.token.cancel();
    }
    _entries.clear();
  }

  Future<void> _fetch(
    String endpoint,
    String apiKey,
    String chuteId,
    _NoncePool entry,
    CancelToken token,
  ) async {
    final start = _now();
    final response = await getTeeJson(
      _dio,
      '$endpoint/e2e/instances/$chuteId',
      maxBytes: 1024 * 1024,
      headers: chutesAuthHeaders(apiKey),
      cancelToken: token,
    );
    if (token.cancelError case final error?) throw error;
    if (response is! Map<String, dynamic>) return;
    final data = response;
    final rawExpiry = data['nonce_expires_at'];
    final rawLifetime = data['nonce_expires_in'];
    final latest = start.add(_maxNonceLifetime);
    var expiry = latest;
    if (rawExpiry is int && rawExpiry > 0 && rawExpiry <= 8640000000000) {
      final advertised = DateTime.fromMillisecondsSinceEpoch(
        rawExpiry * 1000,
        isUtc: true,
      );
      if (advertised.isBefore(expiry)) expiry = advertised;
    }
    if (rawLifetime is int &&
        rawLifetime >= 0 &&
        rawLifetime < _maxNonceLifetime.inSeconds) {
      final advertised = start.add(Duration(seconds: rawLifetime));
      if (advertised.isBefore(expiry)) expiry = advertised;
    }
    final rawInstances = data['instances'];
    if (rawInstances is! List<dynamic>) return;
    entry.seen.removeWhere((_, expiresAt) => !expiresAt.isAfter(start));
    for (final raw in rawInstances.whereType<Map<String, dynamic>>()) {
      final id = raw['instance_id'];
      final encoded = raw['e2e_pubkey'];
      final nonces = raw['nonces'];
      if (!isChutesRoutingId(id) ||
          encoded is! String ||
          encoded.length > 1600 ||
          nonces is! List<dynamic>) {
        continue;
      }
      final Uint8List key;
      try {
        key = base64Decode(encoded);
      } on FormatException {
        continue;
      }
      if (key.lengthInBytes != 1184) continue;
      for (final nonce in nonces.whereType<String>()) {
        if (nonce.isEmpty ||
            nonce.length > 512 ||
            nonce.codeUnits.any((unit) => unit < 33 || unit > 126) ||
            entry.seen.containsKey(nonce)) {
          continue;
        }
        entry.seen[nonce] = expiry;
        entry.leases.add(ChutesInstanceLease(
          instanceId: id as String,
          publicKeyBase64: encoded,
          publicKey: key,
          nonce: nonce,
          expiresAt: expiry,
        ));
      }
    }
  }
}

class _NonceRefresh {
  final token = CancelToken();
  late final Future<void> done;
  int waiters = 0;
}

class _NoncePool {
  final leases = Queue<ChutesInstanceLease>();
  final seen = <String, DateTime>{};
  _NonceRefresh? refresh;

  ChutesInstanceLease? take(DateTime minimumExpiry) {
    while (leases.isNotEmpty) {
      final candidate = leases.removeFirst();
      if (candidate.expiresAt.isAfter(minimumExpiry)) return candidate;
    }
    return null;
  }
}
