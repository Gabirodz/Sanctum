import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui';
import 'package:flutter/foundation.dart';
import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:native_tavern/data/models/chat.dart';
import 'package:native_tavern/data/models/character.dart';
import 'package:share_plus/share_plus.dart';
import 'package:file_picker/file_picker.dart';

/// Service for importing and exporting chat history
/// Compatible with SillyTavern JSONL format
class ChatExportService {
  static const List<String> _supportedImportExtensions = ['jsonl', 'json'];
  static const String _tempExportSubdir = 'chat_exports';
  static const String encryptedExportExtension = 'ntc.enc';
  static const int maxImportFileBytes = 50 * 1024 * 1024;

  /// Warning text for UI dialogs before exporting plaintext chat history (S29).
  static const String plaintextExportWarning =
      'Plaintext chat exports (.jsonl / .json) are NOT encrypted. Anyone with '
      'access to the exported file, cloud sync folder, or receiving app can '
      'read the entire conversation. Use an encrypted export (.ntc.enc) with a '
      'passphrase to protect chat history.';

  /// Returns a format-specific plaintext export warning message (S29).
  static String plaintextExportWarningFor({required bool useJsonl}) {
    final ext = useJsonl ? '.jsonl' : '.json';
    return 'Exporting as $ext writes unencrypted plaintext chat history. '
        'Anyone with access to this file or destination app can read your '
        'messages. Consider using an encrypted export (.$encryptedExportExtension) instead.';
  }

  final Future<Directory> Function() _tempDirectoryProvider;
  final Future<ShareResult> Function(ShareParams params) _shareHandler;
  final Future<String?> Function({
    required String dialogTitle,
    required String fileName,
    required FileType type,
    List<String>? allowedExtensions,
  })? _saveFileHandler;

  ChatExportService({
    Future<Directory> Function()? tempDirectoryProvider,
    Future<ShareResult> Function(ShareParams params)? shareHandler,
    Future<String?> Function({
      required String dialogTitle,
      required String fileName,
      required FileType type,
      List<String>? allowedExtensions,
    })? saveFileHandler,
  })  : _tempDirectoryProvider = tempDirectoryProvider ?? getTemporaryDirectory,
        _shareHandler = shareHandler ?? SharePlus.instance.share,
        _saveFileHandler = saveFileHandler;

  Future<String?> _saveUtf8TextFile({
    required String dialogTitle,
    required String fileName,
    required FileType type,
    required String content,
    List<String>? allowedExtensions,
  }) async {
    if (_saveFileHandler != null) {
      final result = await _saveFileHandler!(
        dialogTitle: dialogTitle,
        fileName: fileName,
        type: type,
        allowedExtensions: allowedExtensions,
      );
      if (result != null) {
        await File(result).writeAsString(content, flush: true);
      }
      return result;
    }

    // BUG-5: file_picker 10.x requires `bytes:` on Android/iOS and writes the
    // file natively on mobile; on desktop it returns a path to write ourselves.
    final isMobile = Platform.isAndroid || Platform.isIOS;
    final bytes = Uint8List.fromList(utf8.encode(content));
    final result = await FilePicker.platform.saveFile(
      dialogTitle: dialogTitle,
      fileName: fileName,
      type: type,
      allowedExtensions: allowedExtensions,
      bytes: isMobile ? bytes : null,
    );
    if (result != null && !isMobile) {
      await File(result).writeAsBytes(bytes, flush: true);
    }
    return result;
  }

  /// Export chat to SillyTavern-compatible JSONL format
  ///
  /// SillyTavern format:
  /// - First line: metadata object with user_name, character_name, create_date
  /// - Following lines: message objects with name, is_user, is_system, send_date, mes, swipes, swipe_id
  Future<String> exportToJsonl(
    Chat chat,
    List<ChatMessage> messages,
    Character character, {
    String? userName,
  }) async {
    final buffer = StringBuffer();

    // First line: metadata
    final metadata = {
      'user_name': userName ?? 'User',
      'character_name': character.name,
      'create_date': chat.createdAt.millisecondsSinceEpoch,
      'chat_metadata': {
        'note_prompt': chat.authorNote,
        'note_depth': chat.authorNoteDepth,
        'note_interval': 1,
        'note_position': 1,
      },
    };
    buffer.writeln(jsonEncode(metadata));

    // Message lines
    for (final message in messages) {
      final isUser = message.role == MessageRole.user;
      final isSystem = message.role == MessageRole.system;

      final messageData = {
        'name': isUser ? (userName ?? 'User') : character.name,
        'is_user': isUser,
        'is_system': isSystem,
        'send_date': message.timestamp.millisecondsSinceEpoch,
        'mes': message.content,
        'swipes': message.swipes,
        'swipe_id': message.currentSwipeIndex,
        if (message.reasoning != null) 'reasoning': message.reasoning,
        if (message.reasoningSwipes != null)
          'reasoning_swipes': message.reasoningSwipes,
        if (message.characterId != null) 'original_avatar': message.characterId,
        if (message.characterName != null)
          'force_avatar': message.characterName,
      };
      buffer.writeln(jsonEncode(messageData));
    }

    return buffer.toString();
  }

  /// Export chat to JSON format (alternative format)
  Future<String> exportToJson(
    Chat chat,
    List<ChatMessage> messages,
    Character character, {
    String? userName,
  }) async {
    final data = {
      'chat_id': chat.id,
      'character_id': chat.characterId,
      'character_name': character.name,
      'user_name': userName ?? 'User',
      'title': chat.title,
      'created_at': chat.createdAt.toIso8601String(),
      'updated_at': chat.updatedAt.toIso8601String(),
      'author_note': chat.authorNote,
      'author_note_depth': chat.authorNoteDepth,
      'author_note_enabled': chat.authorNoteEnabled,
      'messages': messages
          .map((m) => {
                'id': m.id,
                'role': m.role.name,
                'content': m.content,
                'timestamp': m.timestamp.toIso8601String(),
                'swipes': m.swipes,
                'current_swipe_index': m.currentSwipeIndex,
                if (m.reasoning != null) 'reasoning': m.reasoning,
                if (m.reasoningSwipes != null)
                  'reasoning_swipes': m.reasoningSwipes,
                if (m.characterId != null) 'character_id': m.characterId,
                if (m.characterName != null) 'character_name': m.characterName,
              })
          .toList(),
    };

    return const JsonEncoder.withIndent('  ').convert(data);
  }

  static String _safeFileNameSegment(String value, {String fallback = 'chat'}) {
    final sanitized = value
        .replaceAll(RegExp(r'[^A-Za-z0-9._-]+'), '_')
        .replaceAll(RegExp(r'\.{2,}'), '_')
        .replaceAll(RegExp(r'_+'), '_')
        .replaceAll(RegExp(r'^[._]+|[._]+$'), '');
    if (sanitized.isEmpty) return fallback;
    return sanitized.length > 64 ? sanitized.substring(0, 64) : sanitized;
  }

  /// Removes any temporary plaintext chat export files left in the temporary
  /// export directory. Returns the number of files deleted.
  Future<int> cleanupTemporaryExports() async {
    var deleted = 0;
    try {
      final tempDir = await _tempDirectoryProvider();
      final exportDir = Directory(p.join(tempDir.path, _tempExportSubdir));
      if (!await exportDir.exists()) return 0;
      await for (final entity in exportDir.list(followLinks: false)) {
        if (entity is File) {
          try {
            await entity.delete();
            deleted++;
          } catch (_) {
            // Best-effort cleanup.
          }
        }
      }
    } catch (_) {
      // Best-effort cleanup.
    }
    return deleted;
  }

  /// Save exported chat to a transient temp file, invoke the share sheet, and
  /// immediately delete the temporary plaintext file once sharing finishes.
  Future<void> exportAndShare(
    Chat chat,
    List<ChatMessage> messages,
    Character character, {
    String? userName,
    bool useJsonl = true,
    Rect? sharePositionOrigin,
  }) async {
    final content = useJsonl
        ? await exportToJsonl(chat, messages, character, userName: userName)
        : await exportToJson(chat, messages, character, userName: userName);

    final fileName = buildSafeExportFileName(
      character.name,
      chat.id,
      useJsonl: useJsonl,
    );

    // Prune any stale temp exports from interrupted prior shares first.
    await cleanupTemporaryExports();

    final tempDir = await _tempDirectoryProvider();
    final exportDir = Directory(p.join(tempDir.path, _tempExportSubdir));
    await exportDir.create(recursive: true);
    final file = File(p.join(exportDir.path, fileName));
    await file.writeAsString(content, flush: true);

    try {
      await _shareHandler(ShareParams(
        files: [XFile(file.path)],
        subject: 'Chat with ${character.name}',
        sharePositionOrigin: sharePositionOrigin,
      ));
    } finally {
      try {
        if (await file.exists()) {
          await file.delete();
        }
      } catch (_) {
        // Best-effort cleanup.
      }
    }
  }

  /// Encrypts the exported chat inside an authenticated AES-256-GCM envelope
  /// using [EncryptedBackupCrypto.encryptJsonPayload] and [passphrase] (S29).
  Future<String> exportToEncryptedJson(
    Chat chat,
    List<ChatMessage> messages,
    Character character, {
    required String passphrase,
    String? userName,
    bool useJsonl = false,
    int iterations = VaultKeyDerivation.defaultIterations,
  }) async {
    final Map<String, dynamic> payload;
    if (useJsonl) {
      final jsonl = await exportToJsonl(
        chat,
        messages,
        character,
        userName: userName,
      );
      payload = <String, dynamic>{
        'format': 'nativetavern-chat-export',
        'version': 1,
        'encoding': 'jsonl',
        'chat_id': chat.id,
        'character_name': character.name,
        'exported_at': DateTime.now().toUtc().toIso8601String(),
        'content': jsonl,
      };
    } else {
      final jsonText = await exportToJson(
        chat,
        messages,
        character,
        userName: userName,
      );
      payload = <String, dynamic>{
        'format': 'nativetavern-chat-export',
        'version': 1,
        'encoding': 'json',
        'chat_id': chat.id,
        'character_name': character.name,
        'exported_at': DateTime.now().toUtc().toIso8601String(),
        'chat': jsonDecode(jsonText) as Map<String, dynamic>,
      };
    }

    return EncryptedBackupCrypto.encryptJsonPayload(
      payload,
      passphrase,
      iterations: iterations,
    );
  }

  /// Encrypts the chat with [passphrase], writes it to a transient temp file,
  /// invokes the share sheet, and deletes the temp file in `finally` (S29).
  Future<void> exportAndShareEncrypted(
    Chat chat,
    List<ChatMessage> messages,
    Character character, {
    required String passphrase,
    String? userName,
    bool useJsonl = false,
    Rect? sharePositionOrigin,
    int iterations = VaultKeyDerivation.defaultIterations,
  }) async {
    final encryptedEnvelope = await exportToEncryptedJson(
      chat,
      messages,
      character,
      passphrase: passphrase,
      userName: userName,
      useJsonl: useJsonl,
      iterations: iterations,
    );

    final fileName = buildSafeEncryptedExportFileName(character.name, chat.id);
    await cleanupTemporaryExports();

    final tempDir = await _tempDirectoryProvider();
    final exportDir = Directory(p.join(tempDir.path, _tempExportSubdir));
    await exportDir.create(recursive: true);
    final file = File(p.join(exportDir.path, fileName));
    await file.writeAsString(encryptedEnvelope, flush: true);

    try {
      await _shareHandler(ShareParams(
        files: [XFile(file.path)],
        subject: 'Encrypted Chat with ${character.name}',
        sharePositionOrigin: sharePositionOrigin,
      ));
    } finally {
      try {
        if (await file.exists()) {
          await file.delete();
        }
      } catch (_) {
        // Best-effort cleanup.
      }
    }
  }

  /// Encrypts the chat with [passphrase] and saves the AES-256-GCM envelope to
  /// a user-selected file path (`.ntc.enc`) (S29).
  Future<String?> exportEncryptedToFile(
    Chat chat,
    List<ChatMessage> messages,
    Character character, {
    required String passphrase,
    String? userName,
    bool useJsonl = false,
    int iterations = VaultKeyDerivation.defaultIterations,
  }) async {
    final encryptedEnvelope = await exportToEncryptedJson(
      chat,
      messages,
      character,
      passphrase: passphrase,
      userName: userName,
      useJsonl: useJsonl,
      iterations: iterations,
    );

    final fileName = buildSafeEncryptedExportFileName(character.name, chat.id);
    return _saveUtf8TextFile(
      dialogTitle: 'Save Encrypted Chat Export (.$encryptedExportExtension)',
      fileName: fileName,
      type: FileType.any,
      content: encryptedEnvelope,
    );
  }

  /// Decrypts an encrypted chat export envelope produced by
  /// [exportToEncryptedJson] / [exportEncryptedToFile] and imports it (S29).
  Future<ChatImportResult?> importFromEncryptedString(
    String encryptedEnvelope,
    String passphrase,
  ) async {
    final payload = await EncryptedBackupCrypto.decryptJsonPayload(
      encryptedEnvelope,
      passphrase,
    );
    final encoding = payload['encoding']?.toString();
    if (encoding == 'jsonl' && payload['content'] is String) {
      return importFromJsonl(payload['content'] as String);
    }
    if (payload['chat'] is Map<String, dynamic>) {
      return importFromJson(jsonEncode(payload['chat']));
    }
    return importFromJson(jsonEncode(payload));
  }

  /// Save exported chat to downloads folder (unencrypted plaintext).
  ///
  /// Callers should present [plaintextExportWarning] or
  /// [plaintextExportWarningFor] before invoking plaintext export, and offer
  /// [exportEncryptedToFile] as an encrypted alternative (S29).
  Future<String?> exportToFile(
    Chat chat,
    List<ChatMessage> messages,
    Character character, {
    String? userName,
    bool useJsonl = true,
  }) async {
    final content = useJsonl
        ? await exportToJsonl(chat, messages, character, userName: userName)
        : await exportToJson(chat, messages, character, userName: userName);

    final extension = useJsonl ? 'jsonl' : 'json';
    final fileName = buildSafeExportFileName(
      character.name,
      chat.id,
      useJsonl: useJsonl,
    );

    // Let user choose save location
    return _saveUtf8TextFile(
      dialogTitle: 'Save Chat Export',
      fileName: fileName,
      type: FileType.custom,
      allowedExtensions: [extension],
      content: content,
    );
  }

  /// Import chat from JSONL format
  /// Returns a tuple of (metadata, messages)
  Future<ChatImportResult?> importFromJsonl(String content) async {
    final lines = content.trim().split('\n');
    if (lines.isEmpty) return null;

    try {
      // First line is metadata
      final metadata = jsonDecode(lines[0]) as Map<String, dynamic>;
      final userName = metadata['user_name'] as String? ?? 'User';
      final characterName =
          metadata['character_name'] as String? ?? 'Character';
      final createDate = metadata['create_date'] as int?;
      final chatMetadata = metadata['chat_metadata'] as Map<String, dynamic>?;

      // Parse messages
      final messages = <ImportedMessage>[];
      for (var i = 1; i < lines.length; i++) {
        if (lines[i].trim().isEmpty) continue;

        try {
          final msgData = jsonDecode(lines[i]) as Map<String, dynamic>;
          final isUser = msgData['is_user'] as bool? ?? false;
          final isSystem = msgData['is_system'] as bool? ?? false;

          MessageRole role;
          if (isSystem) {
            role = MessageRole.system;
          } else if (isUser) {
            role = MessageRole.user;
          } else {
            role = MessageRole.assistant;
          }

          messages.add(ImportedMessage(
            role: role,
            content: msgData['mes'] as String? ?? '',
            timestamp: msgData['send_date'] != null
                ? DateTime.fromMillisecondsSinceEpoch(
                    msgData['send_date'] as int)
                : DateTime.now(),
            swipes: (msgData['swipes'] as List<dynamic>?)?.cast<String>() ?? [],
            currentSwipeIndex: msgData['swipe_id'] as int? ?? 0,
            reasoning: msgData['reasoning'] as String?,
            reasoningSwipes:
                (msgData['reasoning_swipes'] as List<dynamic>?)?.cast<String>(),
            characterId: msgData['original_avatar'] as String?,
            characterName: msgData['force_avatar'] as String?,
          ));
        } catch (e) {
          // Skip malformed message lines
          continue;
        }
      }

      return ChatImportResult(
        userName: userName,
        characterName: characterName,
        createDate: createDate != null
            ? DateTime.fromMillisecondsSinceEpoch(createDate)
            : DateTime.now(),
        authorNote: chatMetadata?['note_prompt'] as String?,
        authorNoteDepth: chatMetadata?['note_depth'] as int?,
        messages: messages,
      );
    } catch (e) {
      return null;
    }
  }

  /// Import chat from JSON format
  Future<ChatImportResult?> importFromJson(String content) async {
    try {
      final data = jsonDecode(content) as Map<String, dynamic>;

      final userName = data['user_name'] as String? ?? 'User';
      final characterName = data['character_name'] as String? ?? 'Character';
      final createdAt = data['created_at'] != null
          ? DateTime.parse(data['created_at'] as String)
          : DateTime.now();

      final messagesData = data['messages'] as List<dynamic>? ?? [];
      final messages = messagesData.map((m) {
        final msgData = m as Map<String, dynamic>;
        return ImportedMessage(
          role: MessageRole.values.firstWhere(
            (r) => r.name == msgData['role'],
            orElse: () => MessageRole.user,
          ),
          content: msgData['content'] as String? ?? '',
          timestamp: msgData['timestamp'] != null
              ? DateTime.parse(msgData['timestamp'] as String)
              : DateTime.now(),
          swipes: (msgData['swipes'] as List<dynamic>?)?.cast<String>() ?? [],
          currentSwipeIndex: msgData['current_swipe_index'] as int? ?? 0,
          reasoning: msgData['reasoning'] as String?,
          reasoningSwipes:
              (msgData['reasoning_swipes'] as List<dynamic>?)?.cast<String>(),
          characterId: msgData['character_id'] as String?,
          characterName: msgData['character_name'] as String?,
        );
      }).toList();

      return ChatImportResult(
        userName: userName,
        characterName: characterName,
        createDate: createdAt,
        authorNote: data['author_note'] as String?,
        authorNoteDepth: data['author_note_depth'] as int?,
        authorNoteEnabled: data['author_note_enabled'] as bool?,
        messages: messages,
      );
    } catch (e) {
      return null;
    }
  }

  /// Import chat from file
  /// Picks a chat file and imports it. Encrypted exports (`.ntc.enc`) are
  /// decrypted with the passphrase returned by [requestPassphrase]; when the
  /// callback is missing or returns null the import is cancelled (S29).
  Future<ChatImportResult?> importFromFile({
    Future<String?> Function()? requestPassphrase,
  }) async {
    final result = await FilePicker.platform.pickFiles(
      type: FileType.any,
      allowMultiple: false,
    );

    if (result == null || result.files.isEmpty) return null;

    final picked = result.files.first;
    final Uint8List bytes;
    if (picked.path != null) {
      bytes = await BoundedZipReader.readFileWithCap(
        File(picked.path!),
        maxBytes: maxImportFileBytes,
        label: 'chat import',
      );
    } else if (picked.bytes != null) {
      if (picked.bytes!.length > maxImportFileBytes) {
        throw const FormatException(
          'chat import exceeds the maximum allowed size.',
        );
      }
      bytes = picked.bytes!;
    } else {
      return null;
    }
    return importPickedContent(
      fileName: picked.name,
      content: utf8.decode(bytes),
      requestPassphrase: requestPassphrase,
    );
  }

  /// Returns true when [fileName] names an encrypted chat export (`.ntc.enc`).
  static bool isEncryptedExportFileName(String fileName) =>
      fileName.toLowerCase().endsWith('.$encryptedExportExtension');

  /// Imports already-read file [content] according to [fileName]'s extension.
  /// Separated from [importFromFile] so the routing is testable without a
  /// platform file picker.
  @visibleForTesting
  Future<ChatImportResult?> importPickedContent({
    required String fileName,
    required String content,
    Future<String?> Function()? requestPassphrase,
  }) async {
    final lowerName = fileName.toLowerCase();
    if (isEncryptedExportFileName(lowerName)) {
      if (requestPassphrase == null) return null;
      final passphrase = await requestPassphrase();
      if (passphrase == null || passphrase.isEmpty) return null;
      return importFromEncryptedString(content, passphrase);
    }

    final fileExtension =
        lowerName.contains('.') ? lowerName.split('.').last : '';
    if (!_supportedImportExtensions.contains(fileExtension)) {
      return null;
    }

    if (lowerName.endsWith('.jsonl')) {
      return importFromJsonl(content);
    } else {
      return importFromJson(content);
    }
  }

  /// Builds a sanitized export filename free of path separators, traversal
  /// sequences, or control characters (R23).
  @visibleForTesting
  static String buildSafeExportFileName(
    String characterName,
    String chatId, {
    bool useJsonl = true,
  }) {
    final extension = useJsonl ? 'jsonl' : 'json';
    final safeName = _safeFileNameSegment(characterName, fallback: 'character');
    final safeChatId = _safeFileNameSegment(chatId, fallback: 'chat');
    return '${safeName}_$safeChatId.$extension';
  }

  /// Builds a sanitized encrypted chat export filename (`.ntc.enc`) (S29).
  @visibleForTesting
  static String buildSafeEncryptedExportFileName(
    String characterName,
    String chatId,
  ) {
    final safeName = _safeFileNameSegment(characterName, fallback: 'character');
    final safeChatId = _safeFileNameSegment(chatId, fallback: 'chat');
    return '${safeName}_$safeChatId.$encryptedExportExtension';
  }

  /// Auto-detect format and import
  Future<ChatImportResult?> importFromString(String content) async {
    // Try JSONL first (starts with { and has multiple lines)
    if (content.trim().startsWith('{') && content.contains('\n')) {
      final result = await importFromJsonl(content);
      if (result != null) return result;
    }

    // Try JSON
    return importFromJson(content);
  }
}

/// Result of importing a chat
class ChatImportResult {
  final String userName;
  final String characterName;
  final DateTime createDate;
  final String? authorNote;
  final int? authorNoteDepth;
  final bool? authorNoteEnabled;
  final List<ImportedMessage> messages;

  ChatImportResult({
    required this.userName,
    required this.characterName,
    required this.createDate,
    this.authorNote,
    this.authorNoteDepth,
    this.authorNoteEnabled,
    required this.messages,
  });
}

/// Imported message data
class ImportedMessage {
  final MessageRole role;
  final String content;
  final DateTime timestamp;
  final List<String> swipes;
  final int currentSwipeIndex;
  final String? reasoning;
  final List<String>? reasoningSwipes;
  final String? characterId;
  final String? characterName;

  ImportedMessage({
    required this.role,
    required this.content,
    required this.timestamp,
    this.swipes = const [],
    this.currentSwipeIndex = 0,
    this.reasoning,
    this.reasoningSwipes,
    this.characterId,
    this.characterName,
  });

  /// Convert to ChatMessage
  ChatMessage toChatMessage(String chatId, String id) {
    return ChatMessage(
      id: id,
      chatId: chatId,
      role: role,
      content: content,
      timestamp: timestamp,
      swipes: swipes.isEmpty ? [content] : swipes,
      currentSwipeIndex: currentSwipeIndex,
      reasoning: reasoning,
      reasoningSwipes: reasoningSwipes,
      characterId: characterId,
      characterName: characterName,
    );
  }
}
