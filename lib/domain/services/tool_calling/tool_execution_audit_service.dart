import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/domain/models/built_in_tool.dart';
import 'package:native_tavern/domain/models/tool_calling.dart';
import 'package:path/path.dart' as p;

final class ToolExecutionAuditRecord {
  final DateTime timestamp;
  final String callIdFingerprint;
  final String toolName;
  final ToolAccessLevel accessLevel;
  final Map<String, dynamic> parameterSummary;
  final String target;
  final ToolAuthorizationSource authorizationSource;
  final ToolExecutionOutcome result;
  final String? errorCode;
  final int durationMilliseconds;

  ToolExecutionAuditRecord({
    required this.timestamp,
    required this.callIdFingerprint,
    required this.toolName,
    required this.accessLevel,
    required Map<String, dynamic> parameterSummary,
    required this.target,
    required this.authorizationSource,
    required this.result,
    this.errorCode,
    required this.durationMilliseconds,
  }) : parameterSummary = copyToolJsonObject(parameterSummary);

  factory ToolExecutionAuditRecord.fromJson(Map<String, dynamic> json) {
    return ToolExecutionAuditRecord(
      timestamp: DateTime.parse(json['timestamp'] as String),
      callIdFingerprint: json['callIdFingerprint'] as String,
      toolName: json['toolName'] as String,
      accessLevel: ToolAccessLevel.values.firstWhere(
        (candidate) => candidate.name == json['accessLevel'],
      ),
      parameterSummary: Map<String, dynamic>.from(
        json['parameterSummary'] as Map<dynamic, dynamic>? ?? const {},
      ),
      target: json['target'] as String,
      authorizationSource: ToolAuthorizationSource.values.firstWhere(
        (candidate) => candidate.name == json['authorizationSource'],
      ),
      result: ToolExecutionOutcome.values.firstWhere(
        (candidate) => candidate.name == json['result'],
      ),
      errorCode: json['errorCode'] as String?,
      durationMilliseconds: json['durationMilliseconds'] as int? ?? 0,
    );
  }

  Map<String, dynamic> toJson() => {
        'timestamp': timestamp.toUtc().toIso8601String(),
        'callIdFingerprint': callIdFingerprint,
        'toolName': toolName,
        'accessLevel': accessLevel.name,
        'parameterSummary': parameterSummary,
        'target': target,
        'authorizationSource': authorizationSource.name,
        'result': result.name,
        'errorCode': errorCode,
        'durationMilliseconds': durationMilliseconds,
      };
}

abstract interface class ToolExecutionAuditRepository {
  Future<void> record(ToolExecutionAuditRecord record);

  Future<List<ToolExecutionAuditRecord>> readRecent({int limit = 100});
}

final class NoopToolExecutionAuditRepository
    implements ToolExecutionAuditRepository {
  const NoopToolExecutionAuditRepository();

  @override
  Future<void> record(ToolExecutionAuditRecord record) async {}

  @override
  Future<List<ToolExecutionAuditRecord>> readRecent({int limit = 100}) async {
    return const [];
  }
}

final class MemoryToolExecutionAuditRepository
    implements ToolExecutionAuditRepository {
  final List<ToolExecutionAuditRecord> _records = [];

  @override
  Future<void> record(ToolExecutionAuditRecord record) async {
    _records.add(record);
  }

  @override
  Future<List<ToolExecutionAuditRecord>> readRecent({int limit = 100}) async {
    if (limit <= 0) return const [];
    final start = (_records.length - limit).clamp(0, _records.length);
    return _records.sublist(start).reversed.toList(growable: false);
  }
}

final class FileToolExecutionAuditRepository
    implements ToolExecutionAuditRepository {
  static const _relativePath = 'audit/tool_executions.jsonl';

  /// Hard size and entry caps for log rotation (matching external-call audit).
  static const int defaultMaxFileBytes = 1024 * 1024; // 1 MiB
  static const int defaultMaxEntries = 2000;

  final String dataPath;
  final int maxFileBytes;
  final int maxEntries;
  Future<void> _writeTail = Future<void>.value();

  FileToolExecutionAuditRepository({
    required this.dataPath,
    this.maxFileBytes = defaultMaxFileBytes,
    this.maxEntries = defaultMaxEntries,
  });

  File get _file => File(p.join(dataPath, _relativePath));

  @override
  Future<void> record(ToolExecutionAuditRecord record) {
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
    _writeTail = operation.catchError((Object _) {});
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
      if (startOffset > 0 && lines.isNotEmpty) {
        return lines.sublist(1);
      }
      return lines;
    } finally {
      await raf.close();
    }
  }

  @override
  Future<List<ToolExecutionAuditRecord>> readRecent({int limit = 100}) async {
    if (limit <= 0) return const [];
    await _writeTail;
    final file = _file;
    if (!file.existsSync()) return const [];

    final lines = await _readBoundedTailLines(file, maxBytes: maxFileBytes * 2);
    final records = <ToolExecutionAuditRecord>[];
    for (final line in lines.reversed) {
      if (records.length >= limit) break;
      if (line.trim().isEmpty) continue;
      final decrypted = VaultMediaCipher.instance.decryptAuditLine(line);
      if (decrypted == null) continue;
      try {
        records.add(
          ToolExecutionAuditRecord.fromJson(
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

Map<String, dynamic> summarizeToolArguments(
  Map<String, dynamic> arguments, {
  Iterable<String> sensitiveArgumentNames = const [],
}) {
  final sensitive =
      sensitiveArgumentNames.map((name) => name.toLowerCase()).toSet();
  return {
    for (final entry in arguments.entries)
      entry.key: _summarizeValue(
        entry.value,
        sensitive: sensitive.contains(entry.key.toLowerCase()) ||
            _looksSensitive(entry.key),
      ),
  };
}

Object? _summarizeValue(Object? value, {required bool sensitive}) {
  if (value == null) return null;
  if (sensitive) {
    return {
      'type': _valueType(value),
      'redacted': true,
      if (value is String) 'length': value.length,
      if (value is List) 'length': value.length,
      if (value is Map) 'fieldCount': value.length,
    };
  }
  if (value is bool || value is num) return value;
  if (value is String) {
    return {'type': 'string', 'length': value.length, 'redacted': true};
  }
  if (value is List) {
    return {'type': 'list', 'length': value.length, 'redacted': true};
  }
  if (value is Map) {
    return {
      'type': 'object',
      'fieldCount': value.length,
      'redacted': true,
    };
  }
  return {'type': value.runtimeType.toString(), 'redacted': true};
}

String fingerprintToolCallId(String callId) {
  return 'sha256:${sha256.convert(utf8.encode(callId))}';
}

String _valueType(Object? value) {
  if (value == null) return 'null';
  if (value is String) return 'string';
  if (value is bool) return 'boolean';
  if (value is num) return 'number';
  if (value is List) return 'list';
  if (value is Map) return 'object';
  return value.runtimeType.toString();
}

bool _looksSensitive(String key) {
  final normalized = key.toLowerCase().replaceAll(RegExp('[^a-z0-9]'), '');
  return normalized.contains('apikey') ||
      normalized.contains('authorization') ||
      normalized.contains('password') ||
      normalized.contains('secret') ||
      normalized.contains('token') ||
      normalized.contains('credential') ||
      normalized.contains('cookie') ||
      normalized.contains('prompt') ||
      normalized.contains('content') ||
      normalized.contains('query') ||
      normalized.contains('value');
}
