import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:dio/dio.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:path/path.dart' as p;

enum ExternalDataType {
  metadata,
  prompt,
  chatText,
  documentText,
  image,
  audio,
  characterCard,
  toolArguments,
}

enum ExternalCallOutcome { succeeded, failed, cancelled }

enum ExternalCostAttribution { userServiceAccount, noExternalCharge, unknown }

class ExternalCallAuditRecord {
  final DateTime timestamp;
  final String targetDomain;
  final String capabilityId;
  final Set<ExternalDataType> dataTypes;
  final ExternalCallOutcome outcome;
  final ExternalCostAttribution costAttribution;
  final int? statusCode;
  final int durationMilliseconds;

  const ExternalCallAuditRecord({
    required this.timestamp,
    required this.targetDomain,
    required this.capabilityId,
    required this.dataTypes,
    required this.outcome,
    required this.costAttribution,
    this.statusCode,
    this.durationMilliseconds = 0,
  });

  factory ExternalCallAuditRecord.forRequest({
    required Uri requestUri,
    required String capabilityId,
    required Set<ExternalDataType> dataTypes,
    required ExternalCallOutcome outcome,
    required ExternalCostAttribution costAttribution,
    int? statusCode,
    int durationMilliseconds = 0,
    DateTime? timestamp,
  }) {
    return ExternalCallAuditRecord(
      timestamp: timestamp ?? DateTime.now().toUtc(),
      targetDomain: _targetDomain(requestUri),
      capabilityId: capabilityId,
      dataTypes: Set.unmodifiable(dataTypes),
      outcome: outcome,
      costAttribution: costAttribution,
      statusCode: statusCode,
      durationMilliseconds: durationMilliseconds,
    );
  }

  factory ExternalCallAuditRecord.fromJson(Map<String, dynamic> json) {
    return ExternalCallAuditRecord(
      timestamp: DateTime.parse(json['timestamp'] as String),
      targetDomain: json['targetDomain'] as String,
      capabilityId: json['capabilityId'] as String,
      dataTypes: (json['dataTypes'] as List<dynamic>? ?? const [])
          .whereType<String>()
          .map(
            (value) => ExternalDataType.values.firstWhere(
              (candidate) => candidate.name == value,
            ),
          )
          .toSet(),
      outcome: ExternalCallOutcome.values.firstWhere(
        (candidate) => candidate.name == json['outcome'],
      ),
      costAttribution: ExternalCostAttribution.values.firstWhere(
        (candidate) => candidate.name == json['costAttribution'],
      ),
      statusCode: json['statusCode'] as int?,
      durationMilliseconds: json['durationMilliseconds'] as int? ?? 0,
    );
  }

  Map<String, dynamic> toJson() => {
        'timestamp': timestamp.toUtc().toIso8601String(),
        'targetDomain': targetDomain,
        'capabilityId': capabilityId,
        'dataTypes': dataTypes.map((type) => type.name).toList()..sort(),
        'outcome': outcome.name,
        'costAttribution': costAttribution.name,
        'statusCode': statusCode,
        'durationMilliseconds': durationMilliseconds,
      };

  static String _targetDomain(Uri uri) {
    if (uri.host.isEmpty) return 'local';
    final host = uri.host.toLowerCase();
    return uri.hasPort ? '$host:${uri.port}' : host;
  }
}

abstract class ExternalCallAuditRepository {
  Future<void> record(ExternalCallAuditRecord record);

  Future<List<ExternalCallAuditRecord>> readRecent({int limit = 100});
}

class NoopExternalCallAuditRepository implements ExternalCallAuditRepository {
  const NoopExternalCallAuditRepository();

  @override
  Future<void> record(ExternalCallAuditRecord record) async {}

  @override
  Future<List<ExternalCallAuditRecord>> readRecent({int limit = 100}) async {
    return const [];
  }
}

class MemoryExternalCallAuditRepository implements ExternalCallAuditRepository {
  final List<ExternalCallAuditRecord> _records = [];

  @override
  Future<void> record(ExternalCallAuditRecord record) async {
    _records.add(record);
  }

  @override
  Future<List<ExternalCallAuditRecord>> readRecent({int limit = 100}) async {
    final start = (_records.length - limit).clamp(0, _records.length);
    return _records.sublist(start).reversed.toList(growable: false);
  }
}

class FileExternalCallAuditRepository implements ExternalCallAuditRepository {
  static const _relativePath = 'audit/external_calls.jsonl';

  /// Hard size and entry caps for log rotation (R18).
  static const int defaultMaxFileBytes = 1024 * 1024; // 1 MiB
  static const int defaultMaxEntries = 2000;

  final String dataPath;
  final int maxFileBytes;
  final int maxEntries;
  Future<void> _writeTail = Future.value();

  FileExternalCallAuditRepository({
    required this.dataPath,
    this.maxFileBytes = defaultMaxFileBytes,
    this.maxEntries = defaultMaxEntries,
  });

  File get _file => File(p.join(dataPath, _relativePath));

  /// Permanently removes the local external-call audit log (called on wipe).
  Future<void> clear() {
    final operation = _writeTail.then((_) async {
      final file = _file;
      if (file.existsSync()) {
        await file.delete();
      }
    });
    _writeTail = operation.catchError((_) {});
    return operation;
  }

  @override
  Future<void> record(ExternalCallAuditRecord record) {
    final operation = _writeTail.then((_) async {
      final file = _file;
      final String encoded;
      try {
        encoded = VaultMediaCipher.instance.encryptAuditLine(
          jsonEncode(record.toJson()),
        );
      } on VaultMediaLockedException {
        return; // Vault locked mid-call: drop rather than write plaintext.
      }
      await file.parent.create(recursive: true);
      await file.writeAsString(
        '$encoded\n',
        mode: FileMode.append,
        flush: true,
      );
      await _rotateIfNeeded(file);
    });
    _writeTail = operation.catchError((_) {});
    return operation;
  }

  Future<void> _rotateIfNeeded(File file) async {
    if (!file.existsSync()) return;
    final length = await file.length();
    if (length <= maxFileBytes) return;

    final lines = await _readBoundedTailLines(file, maxBytes: maxFileBytes * 2);
    final keepTarget = (maxEntries ~/ 2).clamp(1, maxEntries);
    final kept = <String>[];
    var keptBytes = 0;
    final halfByteBudget = (maxFileBytes ~/ 2).clamp(256, maxFileBytes);

    for (final line in lines.reversed) {
      if (line.trim().isEmpty) continue;
      final lineBytes = utf8.encode(line).length + 1;
      if (kept.length >= keepTarget || keptBytes + lineBytes > halfByteBudget) {
        break;
      }
      kept.add(line);
      keptBytes += lineBytes;
    }

    final rotatedContent =
        kept.isEmpty ? '' : '${kept.reversed.join('\n')}\n';
    final tempFile = File('${file.path}.tmp');
    await tempFile.writeAsString(rotatedContent, flush: true);
    await tempFile.rename(file.path);
  }

  Future<List<String>> _readBoundedTailLines(
    File file, {
    required int maxBytes,
  }) async {
    final length = await file.length();
    if (length <= 0) return const [];
    final startOffset = length > maxBytes ? length - maxBytes : 0;
    final raf = await file.open(mode: FileMode.read);
    try {
      await raf.setPosition(startOffset);
      final bytes = await raf.read(length - startOffset);
      final decoded = utf8.decode(bytes, allowMalformed: true);
      final lines = const LineSplitter().convert(decoded);
      // If we started mid-file, drop the first potentially truncated line.
      if (startOffset > 0 && lines.isNotEmpty) {
        return lines.sublist(1);
      }
      return lines;
    } finally {
      await raf.close();
    }
  }

  @override
  Future<List<ExternalCallAuditRecord>> readRecent({int limit = 100}) async {
    if (limit <= 0) return const [];
    await _writeTail;
    final file = _file;
    if (!file.existsSync()) return const [];

    final lines = await _readBoundedTailLines(file, maxBytes: maxFileBytes * 2);
    final records = <ExternalCallAuditRecord>[];
    for (final line in lines.reversed) {
      if (records.length >= limit) break;
      if (line.trim().isEmpty) continue;
      final decrypted = VaultMediaCipher.instance.decryptAuditLine(line);
      if (decrypted == null) continue;
      try {
        records.add(
          ExternalCallAuditRecord.fromJson(
            jsonDecode(decrypted) as Map<String, dynamic>,
          ),
        );
      } on FormatException {
        continue;
      } on TypeError {
        continue;
      } on StateError {
        continue;
      }
    }
    return records;
  }
}

typedef ExternalDataClassifier = Set<ExternalDataType> Function(
    RequestOptions request);

class ExternalCallAuditInterceptor extends Interceptor {
  static const _startKey = 'nativeTavernAuditStartedAt';

  final ExternalCallAuditRepository repository;
  final String capabilityId;
  final ExternalCostAttribution costAttribution;
  final ExternalDataClassifier classifyData;
  final AiDataSharingConsentRepository consentRepository;
  final Set<String>? allowedLanHttpHosts;
  final DateTime Function() _clock;

  ExternalCallAuditInterceptor({
    required this.repository,
    required this.capabilityId,
    required this.classifyData,
    this.costAttribution = ExternalCostAttribution.userServiceAccount,
    this.consentRepository = const AllowAllAiDataSharingConsentRepository(),
    this.allowedLanHttpHosts,
    DateTime Function()? clock,
  }) : _clock = clock ?? DateTime.now;

  @override
  void onRequest(RequestOptions options, RequestInterceptorHandler handler) {
    // R21: Disable automatic HTTP redirects on audited AI/API calls so
    // credentials cannot be forwarded across hosts and consent/local checks
    // cannot be bypassed via a 30x redirect.
    options.followRedirects = false;
    options.extra[_startKey] = _clock().toUtc().toIso8601String();

    // S5: Enforce Dart-level HTTPS policy (Android's network_security_config
    // does not govern dart:io sockets). Permit https://, loopback/emulator
    // http://, and explicitly opted-in LAN http:// hosts; fail closed on all
    // other cleartext HTTP or unsupported schemes.
    final validation = EndpointSecurityPolicy.validateApiEndpoint(
      options.uri,
      allowedLanHttpHosts: allowedLanHttpHosts,
    );
    if (!validation.allowed) {
      final message = validation.errorMessage ??
          'Cleartext HTTP request blocked by endpoint security policy.';
      _record(options, outcome: ExternalCallOutcome.cancelled);
      handler.reject(
        DioException(
          requestOptions: options,
          type: DioExceptionType.unknown,
          error: CleartextHttpBlockedException(
            uri: options.uri,
            decision: validation.decision,
            message: message,
          ),
          message: message,
        ),
      );
      return;
    }

    if (!_isLocalRequest(options.uri) &&
        !consentRepository.current.allowsRemoteAi) {
      _record(options, outcome: ExternalCallOutcome.cancelled);
      handler.reject(
        DioException(
          requestOptions: options,
          type: DioExceptionType.unknown,
          error: const AiDataSharingConsentRequiredException(),
          message:
              'Remote AI data sharing is disabled. Enable it in Settings > Privacy.',
        ),
      );
      return;
    }
    handler.next(options);
  }

  @override
  void onResponse(
    Response<dynamic> response,
    ResponseInterceptorHandler handler,
  ) {
    _record(
      response.requestOptions,
      outcome: ExternalCallOutcome.succeeded,
      statusCode: response.statusCode,
    );
    handler.next(response);
  }

  @override
  void onError(DioException err, ErrorInterceptorHandler handler) {
    _record(
      err.requestOptions,
      outcome: err.type == DioExceptionType.cancel
          ? ExternalCallOutcome.cancelled
          : ExternalCallOutcome.failed,
      statusCode: err.response?.statusCode,
    );
    handler.next(err);
  }

  void _record(
    RequestOptions request, {
    required ExternalCallOutcome outcome,
    int? statusCode,
  }) {
    final now = _clock().toUtc();
    final startedAt = DateTime.tryParse(
      request.extra[_startKey] as String? ?? '',
    );
    final duration = startedAt == null
        ? 0
        : now.difference(startedAt).inMilliseconds.clamp(0, 1 << 31);

    final record = ExternalCallAuditRecord.forRequest(
      requestUri: request.uri,
      capabilityId: capabilityId,
      dataTypes: classifyData(request),
      outcome: outcome,
      costAttribution: _isLocalRequest(request.uri)
          ? ExternalCostAttribution.noExternalCharge
          : costAttribution,
      statusCode: statusCode,
      durationMilliseconds: duration,
      timestamp: now,
    );
    unawaited(repository.record(record).catchError((_) {}));
  }

  bool _isLocalRequest(Uri uri) {
    final host = uri.host.toLowerCase();
    // R21: Do not treat `*.local` hostnames as implicitly local (mDNS/DNS
    // spoofing can redirect remote-consent checks). Allow only explicit
    // localhost and numeric loopback/private/link-local IP addresses.
    if (host == 'localhost') return true;
    final address = InternetAddress.tryParse(host);
    if (address == null) return false;
    final bytes = address.rawAddress;
    if (address.type == InternetAddressType.IPv4) {
      return bytes[0] == 127 ||
          bytes[0] == 10 ||
          (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
          (bytes[0] == 192 && bytes[1] == 168);
    }

    final isLoopback =
        bytes.take(15).every((byte) => byte == 0) && bytes[15] == 1;
    final isUniqueLocal = (bytes[0] & 0xfe) == 0xfc;
    final isLinkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80;
    return isLoopback || isUniqueLocal || isLinkLocal;
  }
}

Set<ExternalDataType> metadataForGet(
  RequestOptions request,
  Set<ExternalDataType> transmittedData,
) {
  return request.method.toUpperCase() == 'GET'
      ? const {ExternalDataType.metadata}
      : transmittedData;
}
