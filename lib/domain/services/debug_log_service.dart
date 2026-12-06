import 'dart:async';
import 'dart:collection';
import 'dart:developer' as developer;
import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

/// Log entry model
class LogEntry {
  final DateTime timestamp;
  final String level;
  final String message;
  final String? source;
  final String? error;
  final StackTrace? stackTrace;

  const LogEntry({
    required this.timestamp,
    required this.level,
    required this.message,
    this.source,
    this.error,
    this.stackTrace,
  });

  String get formattedTime {
    final h = timestamp.hour.toString().padLeft(2, '0');
    final m = timestamp.minute.toString().padLeft(2, '0');
    final s = timestamp.second.toString().padLeft(2, '0');
    final ms = timestamp.millisecond.toString().padLeft(3, '0');
    return '$h:$m:$s.$ms';
  }

  @override
  String toString() {
    final buffer = StringBuffer();
    buffer.write('[$formattedTime] ');
    if (source != null) {
      buffer.write('[$source] ');
    }
    buffer.write('[$level] ');
    buffer.write(message);
    if (error != null) {
      buffer.write('\n  Error: $error');
    }
    if (stackTrace != null) {
      buffer.write('\n  Stack: $stackTrace');
    }
    return buffer.toString();
  }
}

/// Debug log service that captures and stores logs
class DebugLogService {
  static final DebugLogService _instance = DebugLogService._internal();
  factory DebugLogService() => _instance;
  DebugLogService._internal();

  static const int _maxLogs = 1000;
  static const String _redactedPlaceholder = '[REDACTED]';

  static final List<RegExp> _secretPatterns = <RegExp>[
    // Bearer / API key headers and tokens
    RegExp(r'(Bearer\s+)[A-Za-z0-9._\-~+/=]+', caseSensitive: false),
    RegExp(r'\b(sk-[A-Za-z0-9_\-]{8,})\b'),
    RegExp(
      r'((?:x-api-key|authorization|api[_-]?key|access[_-]?token|refresh[_-]?token|passphrase|password)\s*[:=]\s*)([^\s,;"\x27}]+)',
      caseSensitive: false,
    ),
    // JSON secret fields
    RegExp(
      r'("(?:apiKey|api_key|embeddingApiKey|authorization|bearerToken|token|secret|password|passphrase|customHeaders)"\s*:\s*)"(?:\\.|[^"\\])*"',
      caseSensitive: false,
    ),
  ];

  static final List<RegExp> _messageBodyPatterns = <RegExp>[
    // JSON message / prompt / response / character content fields
    RegExp(
      r'("(?:content|prompt|reasoning|reasoning_content|system|text|body|description|personality|scenario|first_mes|mes_example|summary)"\s*:\s*)"(?:\\.|[^"\\])*"',
      caseSensitive: false,
    ),
    // Role-prefixed prompt dumps such as "[0] user: hello..."
    RegExp(
      r'(\[\d+\]\s*(?:system|user|assistant|tool)\s*:\s*).+',
      caseSensitive: false,
    ),
    // Known content-bearing log prefixes
    RegExp(
      r'((?:Full Content|Content Preview|Context preview|Generated summary|Translation|Detecting language for|WorldRuntime (?:posted|commented)|chunk|Prompt|System)\s*:\s*).+',
      caseSensitive: false,
    ),
  ];

  /// Redacts API keys, tokens, and message/prompt/response bodies from log
  /// text before storing or exporting (R8).
  static String redactSensitiveText(String input) {
    if (input.isEmpty) return input;
    var output = input;
    for (final pattern in _secretPatterns) {
      output = output.replaceAllMapped(pattern, (match) {
        if (match.groupCount >= 2 && match.group(1) != null) {
          return '${match.group(1)}$_redactedPlaceholder';
        }
        if (match.groupCount == 1 &&
            match.group(1) != null &&
            !match.group(1)!.startsWith('sk-')) {
          return '${match.group(1)}$_redactedPlaceholder';
        }
        return _redactedPlaceholder;
      });
    }
    for (final pattern in _messageBodyPatterns) {
      output = output.replaceAllMapped(pattern, (match) {
        final prefix = match.group(1) ?? '';
        if (prefix.endsWith(': ') || prefix.endsWith(':')) {
          final isJsonField = prefix.trimLeft().startsWith('"');
          return isJsonField
              ? '$prefix"$_redactedPlaceholder"'
              : '$prefix$_redactedPlaceholder';
        }
        return '$prefix$_redactedPlaceholder';
      });
    }
    return output;
  }

  final Queue<LogEntry> _logs = Queue<LogEntry>();
  final _logController = StreamController<LogEntry>.broadcast();
  
  bool _isCapturing = false;
  DebugPrintCallback? _originalDebugPrint;

  /// Stream of new log entries
  Stream<LogEntry> get logStream => _logController.stream;

  /// Get all current logs
  List<LogEntry> get logs => _logs.toList();

  /// Whether log capturing is active
  bool get isCapturing => _isCapturing;

  /// Start capturing logs
  void startCapturing() {
    if (_isCapturing) return;
    _isCapturing = true;

    // Override debugPrint to capture Flutter logs (always redacting bodies/secrets)
    _originalDebugPrint = debugPrint;
    debugPrint = (String? message, {int? wrapWidth}) {
      final sanitized =
          message == null ? null : redactSensitiveText(message);
      // Call original debugPrint
      if (kDebugMode) {
        _originalDebugPrint?.call(sanitized, wrapWidth: wrapWidth);
      }

      // Capture the redacted log
      if (sanitized != null) {
        _addLog(LogEntry(
          timestamp: DateTime.now(),
          level: 'DEBUG',
          message: sanitized,
          source: 'Flutter',
        ));
      }
    };

    // Add initial log entry
    _addLog(LogEntry(
      timestamp: DateTime.now(),
      level: 'INFO',
      message: 'Debug log capturing started',
      source: 'DebugLogService',
    ));
  }

  /// Stop capturing logs
  void stopCapturing() {
    if (!_isCapturing) return;
    _isCapturing = false;

    // Restore original debugPrint
    if (_originalDebugPrint != null) {
      debugPrint = _originalDebugPrint!;
      _originalDebugPrint = null;
    }

    _addLog(LogEntry(
      timestamp: DateTime.now(),
      level: 'INFO',
      message: 'Debug log capturing stopped',
      source: 'DebugLogService',
    ));
  }

  /// Add a log entry manually (redacts message bodies and secrets, R8).
  void log(
    String message, {
    String level = 'INFO',
    String? source,
    String? error,
    StackTrace? stackTrace,
  }) {
    if (!_isCapturing) return;

    final redactedMessage = redactSensitiveText(message);
    final redactedError = error == null ? null : redactSensitiveText(error);

    _addLog(LogEntry(
      timestamp: DateTime.now(),
      level: level,
      message: redactedMessage,
      source: source,
      error: redactedError,
      stackTrace: stackTrace,
    ));

    // Only log to developer console in debug builds.
    if (kDebugMode) {
      developer.log(
        redactedMessage,
        name: source ?? 'App',
        error: redactedError,
        stackTrace: stackTrace,
      );
    }
  }

  void _addLog(LogEntry entry) {
    _logs.add(entry);
    
    // Keep only the last _maxLogs entries
    while (_logs.length > _maxLogs) {
      _logs.removeFirst();
    }
    
    _logController.add(entry);
  }

  /// Clear all logs
  void clearLogs() {
    _logs.clear();
  }

  /// Export logs as string (always redacted)
  String exportLogs() {
    return _logs.map((e) => redactSensitiveText(e.toString())).join('\n');
  }

  /// Dispose the service
  void dispose() {
    stopCapturing();
    _logController.close();
  }
}

/// Provider for debug log service
final debugLogServiceProvider = Provider<DebugLogService>((ref) {
  return DebugLogService();
});

/// Provider for log entries stream
final logEntriesStreamProvider = StreamProvider<LogEntry>((ref) {
  final service = ref.watch(debugLogServiceProvider);
  return service.logStream;
});

/// Provider for all current logs
final currentLogsProvider = Provider<List<LogEntry>>((ref) {
  // Watch the stream to trigger rebuilds
  ref.watch(logEntriesStreamProvider);
  final service = ref.watch(debugLogServiceProvider);
  return service.logs;
});
