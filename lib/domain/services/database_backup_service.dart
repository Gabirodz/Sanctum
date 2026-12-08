import 'dart:convert';
import 'package:drift/drift.dart';
import 'package:flutter/foundation.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/domain/services/venice/venice_intel_crl_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/database_backup_v15_adapter.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';

/// Service for exporting and importing database data for backup purposes
class DatabaseBackupService {
  final AppDatabase _db;
  final int _defaultBackupIterations;

  DatabaseBackupService(
    this._db, {
    int defaultBackupIterations = VaultKeyDerivation.defaultIterations,
  }) : _defaultBackupIterations = defaultBackupIterations;

  /// Export all database data to a map suitable for backup.
  ///
  /// When [advanceSequence] is `true` (default for actual backup exports),
  /// increments the vault's monotonic backup sequence number and embeds it in
  /// the exported payload so restoring an older backup triggers a rollback
  /// warning (B-9). Pass `false` for read-only local snapshots during restore.
  Future<Map<String, dynamic>> exportAllData({
    bool advanceSequence = true,
  }) async {
    final backupSequence = advanceSequence
        ? await _incrementBackupSequence()
        : await readBackupSequence();
    final characters = await _db.select(_db.characters).get();
    final chats = await _db.select(_db.chats).get();
    final messages = await _db.select(_db.messages).get();
    final worldInfos = await _db.select(_db.worldInfos).get();
    final worldInfoEntries = await _db.select(_db.worldInfoEntries).get();
    final llmConfigs = await _db.select(_db.llmConfigs).get();
    final personas = await _db.select(_db.personas).get();
    final groups = await _db.select(_db.groups).get();
    final bookmarks = await _db.select(_db.bookmarks).get();
    final tags = await _db.select(_db.tags).get();
    final characterTags = await _db.select(_db.characterTags).get();
    final globalStates = await _db.select(_db.globalStates).get();

    return {
      if (backupSequence > 0) 'backupSequence': backupSequence,
      'characters':
          _listToMap(characters.map((c) => c.toJson()).toList(), 'id'),
      'chats': _listToMap(chats.map((c) => c.toJson()).toList(), 'id'),
      'messages': _listToMap(messages.map((m) => m.toJson()).toList(), 'id'),
      'worldInfos':
          _listToMap(worldInfos.map((w) => w.toJson()).toList(), 'id'),
      'worldInfoEntries':
          _listToMap(worldInfoEntries.map((e) => e.toJson()).toList(), 'id'),
      // Credentials are device-local and must never leave the device in a backup.
      'llmConfigs': _listToMap(
        llmConfigs.map((config) {
          final json = config.toJson();
          json['apiKey'] = null;
          return json;
        }).toList(),
        'id',
      ),
      'personas': _listToMap(personas.map((p) => p.toJson()).toList(), 'id'),
      'groups': _listToMap(groups.map((g) => g.toJson()).toList(), 'id'),
      'bookmarks': _listToMap(bookmarks.map((b) => b.toJson()).toList(), 'id'),
      'tags': _listToMap(tags.map((t) => t.toJson()).toList(), 'id'),
      'characterTags': characterTags
          .map((ct) => {'characterId': ct.characterId, 'tagId': ct.tagId})
          .toList(),
      'globalStates': _listToMap(
        globalStates
            .where(
              (g) =>
                  g.key != backupSequenceStateKey &&
                  g.key != VaultMediaCipher.mediaKeyStateKey &&
                  g.key != VeniceIntelCrlStore.globalStateKey,
            )
            .map((g) => _redactGlobalStateSecrets(g.toJson()))
            .toList(),
        'key',
      ),
      ...await DatabaseBackupV15Adapter(_db).exportData(),
    };
  }

  /// Protected `global_states` key storing this vault's monotonic backup
  /// sequence number (B-9). Starts with `vault_` so backups can never overwrite
  /// it via `globalStates`.
  static const String backupSequenceStateKey = 'vault_backup_sequence';

  /// Reads the vault's current monotonic backup sequence number (`0` if none
  /// has been recorded yet).
  Future<int> readBackupSequence() async {
    final row = await (_db.select(_db.globalStates)
          ..where((t) => t.key.equals(backupSequenceStateKey)))
        .getSingleOrNull();
    if (row == null) return 0;
    final parsed = int.tryParse(row.value.trim());
    return parsed != null && parsed > 0 ? parsed : 0;
  }

  Future<int> _incrementBackupSequence() async {
    final next = (await readBackupSequence()) + 1;
    await _writeBackupSequence(next);
    return next;
  }

  Future<void> _writeBackupSequence(int sequence) async {
    if (sequence <= 0) return;
    await _db.into(_db.globalStates).insertOnConflictUpdate(
          GlobalStatesCompanion.insert(
            key: backupSequenceStateKey,
            value: sequence.toString(),
            updatedAt: DateTime.now().toUtc(),
          ),
        );
  }

  /// Upper bound for an accepted backup sequence. A crafted backup with a huge
  /// value (e.g. 2^63-1) would otherwise overflow the next increment and
  /// silently disable rollback detection (B-9).
  static const int _maxBackupSequence = 1 << 40;

  static int? _extractBackupSequence(Map<String, dynamic> data) {
    final raw = data['backupSequence'] ??
        (data['data'] is Map ? (data['data'] as Map)['backupSequence'] : null);
    int? value;
    if (raw is int) {
      value = raw;
    } else if (raw is num && raw.isFinite && raw == raw.toInt()) {
      value = raw.toInt();
    } else if (raw is String) {
      value = int.tryParse(raw.trim());
    }
    if (value == null || value <= 0 || value > _maxBackupSequence) return null;
    return value;
  }

  /// Exports all database data inside an authenticated AES-256-GCM encrypted
  /// envelope derived from [passphrase] (credentials remain scrubbed).
  Future<String> exportEncryptedBackup(
    String passphrase, {
    int? iterations,
  }) async {
    final data = await exportAllData();
    return EncryptedBackupCrypto.encryptJsonPayload(
      data,
      passphrase,
      iterations: iterations ?? _defaultBackupIterations,
    );
  }

  /// Decrypts an encrypted backup envelope using [passphrase] and imports it.
  ///
  /// Unless [allowEndpointImport] is explicitly set to `true` after user
  /// confirmation, endpoint and credential fields (`apiUrl`, `apiKey`,
  /// `customHeaders`, `openRouterProvider`) in `globalStates` and existing
  /// `llmConfigs` rows are stripped so an untrusted backup cannot redirect LLM
  /// traffic to an attacker-controlled server.
  Future<ImportResult> importEncryptedBackup({
    required String encryptedEnvelope,
    required String passphrase,
    required ImportMode mode,
    bool allowEndpointImport = false,
  }) async {
    final data = await EncryptedBackupCrypto.decryptJsonPayload(
      encryptedEnvelope,
      passphrase,
    );
    return importData(
      data: data,
      mode: mode,
      allowEndpointImport: allowEndpointImport,
    );
  }

  static const String _defaultVeniceApiUrl = 'https://api.venice.ai/api/v1';
  static const String _defaultVeniceE2eeModel = 'e2ee-qwen3-6-35b-a3b';

  static const Set<String> _protectedLlmGlobalStateFields = <String>{
    'apiKey',
    'apiUrl',
    'customHeaders',
    'openRouterProvider',
    'provider',
  };

  /// Venice E2EE security flags that must never be weakened or disabled by an
  /// imported backup (S1).
  static const Set<String> _pinnedTrueVeniceLlmFields = <String>{
    'veniceE2eeEnabled',
    'veniceRequireE2ee',
    'veniceStrictE2ee',
    'veniceAutoVerifySignatures',
    'veniceFoldAssistantHistory',
  };

  /// Security-critical `global_states` keys that must never be injected or
  /// overwritten from a backup restore (S1, S2).
  @visibleForTesting
  static const Set<String> blockedGlobalStateKeys = <String>{
    'ai_data_sharing_choice',
    'venice_tofu_measurement_pins',
    'mcp_settings',
    'tool_permissions',
    'prompt_manager_config',
    'prompt_manager_custom_presets',
    'prompt_manager_active_preset_id',
    'regex_scripts',
    'global_regex_scripts',
    'regex_settings',
  };

  static const List<String> _blockedGlobalStateKeyPrefixes = <String>[
    'character_regex_scripts_',
    'mcp_',
    'tool_permission',
    'vault_',
  ];

  /// Explicit allowlist of safe non-security `global_states` keys that may be
  /// restored directly without custom field sanitization (S2).
  @visibleForTesting
  static const Set<String> allowedPassthroughGlobalStateKeys = <String>{
    'locale',
    'app_locale',
    'active_theme_id',
    'custom_themes',
    'sprite_settings',
    'tokenizer_settings',
    'cfg_scale_settings',
    'logit_bias_settings',
    'logprobs_settings',
    'data_bank_context_settings',
  };

  /// Safe appearance/UX keys permitted inside `app_settings` on restore (S2).
  static const Set<String> _allowedAppSettingsKeys = <String>{
    'theme',
    'language',
    'enableNotifications',
    'enableHaptics',
    'defaultCharacterSortOrder',
    'confirmBeforeDelete',
    'autoSaveChats',
    'useCharacterAvatarAsBackground',
    'enableBackgroundBlur',
    'backgroundOpacity',
    'backgroundImageFit',
    'backgroundImageZoom',
    'backgroundImageAlignmentY',
    'chatLayoutMode',
    'memoryContextTokenBudget',
    'storyEnabled',
    'storyTurnsPerChapter',
    'storyHighConfidenceThreshold',
  };

  /// Privacy/remote-egress toggles inside `app_settings` whose local values
  /// are always preserved so a backup cannot silently enable logging or remote
  /// egress features (S2).
  static const Set<String> _preservedLocalAppSettingsKeys = <String>{
    'enableDebugLog',
    'memoryAutoExtractionEnabled',
    'memoryContextEnabled',
    'memorySemanticSearchEnabled',
    'momentsEnabled',
  };

  /// Safe appearance keys permitted inside `app_settings.chatAppearance` (S2).
  static const Set<String> _allowedChatAppearanceKeys = <String>{
    'fontSize',
    'removeBubbleTransparency',
    'bubbleOpacity',
    'userBubbleColor',
    'assistantBubbleColor',
    'userTextColor',
    'assistantTextColor',
    'actionTextColor',
    'italicizeActions',
    'dialogueTextColor',
    'boldTextColor',
    'useOpaqueVnPanel',
  };

  /// Non-LLM service settings rows stored in `global_states` (R10 / S3) whose
  /// credentials, endpoints, providers, options, and enabled flags must be
  /// redacted on export and protected on import.
  static const Map<String, Set<String>> _serviceSecretFieldsByKey =
      <String, Set<String>>{
    'tts_settings': <String>{'apiKey'},
    'stt_settings': <String>{'apiKey'},
    'image_gen_settings': <String>{'apiKey', 'apiKeys'},
    'translation_settings': <String>{'apiKey'},
    'vector_storage_settings': <String>{'embeddingApiKey'},
  };

  static const Map<String, Set<String>> _serviceProtectedFieldsByKey =
      <String, Set<String>>{
    'tts_settings': <String>{
      'apiKey',
      'apiEndpoint',
      'provider',
      'providerOptions',
      'enabled',
    },
    'stt_settings': <String>{
      'apiKey',
      'apiEndpoint',
      'provider',
      'providerOptions',
      'enabled',
    },
    'image_gen_settings': <String>{
      'apiKey',
      'apiKeys',
      'apiEndpoint',
      'apiEndpoints',
      'provider',
      'providerOptions',
      'enabled',
    },
    'translation_settings': <String>{
      'apiKey',
      'apiEndpoint',
      'provider',
      'providerOptions',
      'enabled',
    },
    'vector_storage_settings': <String>{
      'embeddingApiKey',
      'embeddingEndpoint',
      'provider',
      'providerOptions',
      'enabled',
    },
  };

  /// Returns `true` if [key] is explicitly blocked from backup restore.
  @visibleForTesting
  static bool isBlockedGlobalStateKey(String key) {
    if (blockedGlobalStateKeys.contains(key)) return true;
    for (final prefix in _blockedGlobalStateKeyPrefixes) {
      if (key.startsWith(prefix)) return true;
    }
    return false;
  }

  /// Sanitizes an imported `app_settings` JSON map using an explicit allowlist,
  /// pinning `chatAppearance.blockRemoteImages` to the stricter of local vs
  /// backup (defaulting to `true` when no local value exists), and preserving
  /// local `enableDebugLog` and memory/semantic-search/moments toggles (S2).
  static Map<String, dynamic> sanitizeAppSettingsMap({
    required Map<String, dynamic> incoming,
    required Map<String, dynamic>? existing,
  }) {
    final sanitized = <String, dynamic>{};

    for (final field in _allowedAppSettingsKeys) {
      if (incoming.containsKey(field)) {
        sanitized[field] = incoming[field];
      } else if (existing != null && existing.containsKey(field)) {
        sanitized[field] = existing[field];
      }
    }

    // Preserve local privacy/debug/egress toggles; never let a backup enable
    // them on a fresh or existing device.
    for (final field in _preservedLocalAppSettingsKeys) {
      if (existing != null && existing.containsKey(field)) {
        sanitized[field] = existing[field];
      }
    }

    // Allowlist chatAppearance fields and pin blockRemoteImages to the stricter
    // of local vs incoming (defaulting local to true when absent).
    final existingAppearance = existing?['chatAppearance'];
    final incomingAppearance = incoming['chatAppearance'];
    final sanitizedAppearance = <String, dynamic>{};
    if (existingAppearance is Map) {
      for (final field in _allowedChatAppearanceKeys) {
        if (existingAppearance.containsKey(field)) {
          sanitizedAppearance[field] = existingAppearance[field];
        }
      }
    }
    if (incomingAppearance is Map) {
      for (final field in _allowedChatAppearanceKeys) {
        if (incomingAppearance.containsKey(field)) {
          sanitizedAppearance[field] = incomingAppearance[field];
        }
      }
    }
    final bool localBlock = existingAppearance is Map &&
            existingAppearance['blockRemoteImages'] is bool
        ? existingAppearance['blockRemoteImages'] as bool
        : true;
    final bool incomingBlock = incomingAppearance is Map &&
            incomingAppearance['blockRemoteImages'] is bool
        ? incomingAppearance['blockRemoteImages'] as bool
        : localBlock;
    sanitizedAppearance['blockRemoteImages'] = localBlock || incomingBlock;
    sanitized['chatAppearance'] = sanitizedAppearance;

    return sanitized;
  }

  /// Strips any remote `imageUrl` from a serialized `ChatBackground` JSON
  /// string (S2 / S21). Returns `null` if the value is malformed or a bare
  /// remote URL.
  static String? sanitizeChatBackgroundJson(String rawJson) {
    final trimmed = rawJson.trim();
    if (trimmed.isEmpty) return null;
    if (!trimmed.startsWith('{')) {
      final lower = trimmed.toLowerCase();
      if (lower.startsWith('http://') ||
          lower.startsWith('https://') ||
          lower.startsWith('data:') ||
          lower.startsWith('//')) {
        return null;
      }
      return rawJson;
    }
    try {
      final decoded = jsonDecode(trimmed);
      if (decoded is! Map<String, dynamic>) return null;
      final sanitized = Map<String, dynamic>.from(decoded);
      final removedUrl = sanitized.remove('imageUrl');
      final hasRemoteUrl =
          removedUrl is String && removedUrl.trim().isNotEmpty;
      final imagePath = sanitized['imagePath'];
      final hasLocalPath = imagePath is String && imagePath.trim().isNotEmpty;
      if (sanitized['type'] == 'image' && (hasRemoteUrl || !hasLocalPath)) {
        if (!hasLocalPath) {
          sanitized['type'] = 'none';
        }
      }
      return jsonEncode(sanitized);
    } catch (_) {
      return null;
    }
  }

  /// Strips device-local API keys stored in `global_states` (`llm_config`,
  /// `llm_provider_config_*`, `connection_profiles`, `tts_settings`,
  /// `stt_settings`, `image_gen_settings`, `translation_settings`,
  /// `vector_storage_settings`, `ai_custom_presets`) before backup export.
  Map<String, dynamic> _redactGlobalStateSecrets(Map<String, dynamic> rowJson) {
    final key = rowJson['key']?.toString() ?? '';
    final value = rowJson['value'];
    if (value is! String || value.isEmpty) {
      return rowJson;
    }

    if (key == 'llm_config' || key.startsWith('llm_provider_config_')) {
      try {
        final decoded = jsonDecode(value);
        if (decoded is Map<String, dynamic> &&
            (decoded.containsKey('apiKey') ||
                decoded.containsKey('customHeaders'))) {
          final redacted = Map<String, dynamic>.from(decoded);
          if (redacted.containsKey('apiKey')) {
            redacted['apiKey'] = '';
          }
          redacted.remove('customHeaders');
          return <String, dynamic>{
            ...rowJson,
            'value': jsonEncode(redacted),
          };
        }
      } catch (_) {
        // Leave malformed JSON unchanged.
      }
    } else if (_serviceSecretFieldsByKey.containsKey(key)) {
      try {
        final decoded = jsonDecode(value);
        if (decoded is Map<String, dynamic>) {
          final redacted = Map<String, dynamic>.from(decoded);
          for (final field in _serviceSecretFieldsByKey[key]!) {
            if (!redacted.containsKey(field)) continue;
            if (redacted[field] is Map) {
              redacted[field] = <String, dynamic>{};
            } else {
              redacted[field] = '';
            }
          }
          redacted.remove('customHeaders');
          return <String, dynamic>{
            ...rowJson,
            'value': jsonEncode(redacted),
          };
        }
      } catch (_) {
        // Leave malformed JSON unchanged.
      }
    } else if (key == 'ai_custom_presets') {
      try {
        final decoded = jsonDecode(value);
        if (decoded is List<dynamic>) {
          final redactedPresets = decoded.map((dynamic entry) {
            if (entry is! Map<String, dynamic>) return entry;
            final copy = Map<String, dynamic>.from(entry);
            final providerSettings = copy['providerSettings'];
            if (providerSettings is Map<String, dynamic>) {
              copy['providerSettings'] = providerSettings.map((pKey, pVal) {
                if (pVal is Map<String, dynamic>) {
                  final cleaned = Map<String, dynamic>.from(pVal)
                    ..remove('apiKey')
                    ..remove('api_key')
                    ..remove('customHeaders')
                    ..remove('custom_headers');
                  return MapEntry(pKey, cleaned);
                }
                return MapEntry(pKey, pVal);
              });
            }
            return copy;
          }).toList();
          return <String, dynamic>{
            ...rowJson,
            'value': jsonEncode(redactedPresets),
          };
        }
      } catch (_) {
        // Leave malformed JSON unchanged.
      }
    } else if (key == 'connection_profiles') {
      try {
        final decoded = jsonDecode(value);
        if (decoded is List<dynamic>) {
          final redactedProfiles = decoded.map((dynamic entry) {
            if (entry is Map<String, dynamic>) {
              final copy = Map<String, dynamic>.from(entry);
              final config = copy['config'];
              if (config is Map<String, dynamic> &&
                  (config.containsKey('apiKey') ||
                      config.containsKey('customHeaders'))) {
                final redactedConfig = Map<String, dynamic>.from(config);
                if (redactedConfig.containsKey('apiKey')) {
                  redactedConfig['apiKey'] = '';
                }
                redactedConfig.remove('customHeaders');
                copy['config'] = redactedConfig;
              }
              return copy;
            }
            return entry;
          }).toList();
          return <String, dynamic>{
            ...rowJson,
            'value': jsonEncode(redactedProfiles),
          };
        }
      } catch (_) {
        // Leave malformed JSON unchanged.
      }
    }

    return rowJson;
  }

  /// Convert a list of items to a map keyed by the specified field
  Map<String, dynamic> _listToMap(
      List<Map<String, dynamic>> list, String keyField) {
    final map = <String, dynamic>{};
    for (final item in list) {
      final key = item[keyField];
      if (key != null) {
        map[key.toString()] = item;
      }
    }
    return map;
  }

  /// Drops restored attachment entries whose path contains traversal segments
  /// or does not live inside an expected `attachments/` or `chat_images/`
  /// subdirectory (UC2-1).
  static String? _sanitizeRestoredAttachmentsJson(String? rawJson) {
    if (rawJson == null || rawJson.trim().isEmpty) return rawJson;
    try {
      final decoded = jsonDecode(rawJson);
      if (decoded is! List) return '[]';
      final kept = <dynamic>[];
      for (final item in decoded) {
        if (item is! Map) continue;
        final pathValue = item['path']?.toString().trim() ?? '';
        if (pathValue.isEmpty) continue;
        final normalized = pathValue.replaceAll('\\', '/');
        final segments = normalized.split('/');
        if (segments.any((s) => s == '..')) continue;
        final inAllowedDir = normalized.contains('/attachments/') ||
            normalized.startsWith('attachments/') ||
            normalized.contains('/chat_images/') ||
            normalized.startsWith('chat_images/');
        if (!inAllowedDir) continue;
        kept.add(item);
      }
      return jsonEncode(kept);
    } catch (_) {
      return '[]';
    }
  }

  /// Safely parse a DateTime from various formats (String or int timestamp)
  DateTime? _parseDateTime(dynamic value) {
    if (value == null) return null;
    if (value is DateTime) return value;
    if (value is String) return DateTime.tryParse(value);
    if (value is int) {
      // Assume milliseconds since epoch if > 10 billion, otherwise seconds
      if (value > 10000000000) {
        return DateTime.fromMillisecondsSinceEpoch(value);
      } else {
        return DateTime.fromMillisecondsSinceEpoch(value * 1000);
      }
    }
    return null;
  }

  /// Import data from a backup, with support for different restore modes.
  ///
  /// By default ([allowEndpointImport] == `false`), endpoint and credential
  /// fields (`apiUrl`, `apiKey`, `customHeaders`, `openRouterProvider`) in
  /// imported `llm_config`, `llm_provider_config_*`, and `connection_profiles`
  /// global state rows — as well as `endpoint` on existing `llmConfigs` rows —
  /// are stripped/preserved from local state so a malicious backup cannot
  /// hijack LLM traffic and exfiltrate a recovered API key.
  Future<ImportResult> importData({
    required Map<String, dynamic> data,
    required ImportMode mode,
    bool allowEndpointImport = false,
  }) async {
    final result = ImportResult();

    // Log backup data structure
    debugPrint('[DatabaseBackup] Starting import with mode: $mode');
    debugPrint('[DatabaseBackup] Backup data keys: ${data.keys.toList()}');
    if (data.containsKey('characters')) {
      final chars = data['characters'];
      debugPrint(
          '[DatabaseBackup] Characters in backup: ${chars is Map ? chars.length : 'invalid type: ${chars.runtimeType}'}');
    }
    if (data.containsKey('chats')) {
      final chats = data['chats'];
      debugPrint(
          '[DatabaseBackup] Chats in backup: ${chats is Map ? chats.length : 'invalid type: ${chats.runtimeType}'}');
    }
    if (data.containsKey('messages')) {
      final msgs = data['messages'];
      debugPrint(
          '[DatabaseBackup] Messages in backup: ${msgs is Map ? msgs.length : 'invalid type: ${msgs.runtimeType}'}');
    }

    // Import in order of dependencies
    // 1. Characters (no dependencies)
    if (data.containsKey('characters')) {
      debugPrint('[DatabaseBackup] Importing characters...');
      final charResult = await _importCharacters(
        data['characters'] as Map<String, dynamic>,
        mode,
      );
      result.charactersAdded = charResult.added;
      result.charactersUpdated = charResult.updated;
      result.charactersSkipped = charResult.skipped;
      debugPrint(
          '[DatabaseBackup] Characters import result: added=${charResult.added}, updated=${charResult.updated}, skipped=${charResult.skipped}');
    } else {
      debugPrint('[DatabaseBackup] WARNING: No characters key in backup data!');
    }

    // 2. Tags (no dependencies)
    if (data.containsKey('tags')) {
      final tagResult = await _importTags(
        data['tags'] as Map<String, dynamic>,
        mode,
      );
      result.tagsAdded = tagResult.added;
      result.tagsUpdated = tagResult.updated;
      result.tagsSkipped = tagResult.skipped;
    }

    // 3. Character-Tags junction (depends on characters and tags)
    if (data.containsKey('characterTags')) {
      await _importCharacterTags(
        data['characterTags'] as List<dynamic>,
        mode,
      );
    }

    // 4. World Infos (may depend on characters)
    if (data.containsKey('worldInfos')) {
      final wiResult = await _importWorldInfos(
        data['worldInfos'] as Map<String, dynamic>,
        mode,
      );
      result.worldInfosAdded = wiResult.added;
      result.worldInfosUpdated = wiResult.updated;
      result.worldInfosSkipped = wiResult.skipped;
    }

    // 5. World Info Entries (depends on world infos)
    if (data.containsKey('worldInfoEntries')) {
      await _importWorldInfoEntries(
        data['worldInfoEntries'] as Map<String, dynamic>,
        mode,
      );
    }

    // 6. Groups (no dependencies, but members reference characters)
    if (data.containsKey('groups')) {
      final groupResult = await _importGroups(
        data['groups'] as Map<String, dynamic>,
        mode,
      );
      result.groupsAdded = groupResult.added;
      result.groupsUpdated = groupResult.updated;
      result.groupsSkipped = groupResult.skipped;
    }

    // 7. Personas (no dependencies)
    if (data.containsKey('personas')) {
      final personaResult = await _importPersonas(
        data['personas'] as Map<String, dynamic>,
        mode,
      );
      result.personasAdded = personaResult.added;
      result.personasUpdated = personaResult.updated;
      result.personasSkipped = personaResult.skipped;
    }

    // 8. LLM Configs (no dependencies)
    if (data.containsKey('llmConfigs')) {
      final llmResult = await _importLlmConfigs(
        data['llmConfigs'] as Map<String, dynamic>,
        mode,
        allowEndpointImport: allowEndpointImport,
      );
      result.llmConfigsAdded = llmResult.added;
      result.llmConfigsUpdated = llmResult.updated;
      result.llmConfigsSkipped = llmResult.skipped;
    }

    // 9. Chats (depends on characters)
    if (data.containsKey('chats')) {
      final chatResult = await _importChats(
        data['chats'] as Map<String, dynamic>,
        mode,
      );
      result.chatsAdded = chatResult.added;
      result.chatsUpdated = chatResult.updated;
      result.chatsSkipped = chatResult.skipped;
    }

    // 10. Messages (depends on chats)
    if (data.containsKey('messages')) {
      final msgResult = await _importMessages(
        data['messages'] as Map<String, dynamic>,
        mode,
      );
      result.messagesAdded = msgResult.added;
      result.messagesUpdated = msgResult.updated;
      result.messagesSkipped = msgResult.skipped;
    }

    // 11. Bookmarks (depends on chats and messages)
    if (data.containsKey('bookmarks')) {
      final bookmarkResult = await _importBookmarks(
        data['bookmarks'] as Map<String, dynamic>,
        mode,
      );
      result.bookmarksAdded = bookmarkResult.added;
      result.bookmarksUpdated = bookmarkResult.updated;
      result.bookmarksSkipped = bookmarkResult.skipped;
    }
    // 12. Global States (no dependencies)
    if (data.containsKey('globalStates')) {
      final gsResult = await _importGlobalStates(
        data['globalStates'] as Map<String, dynamic>,
        mode,
        allowEndpointImport: allowEndpointImport,
      );
      // We don't track stats for global states specifically in result object yet,
      // but migration happens successfully.
      debugPrint(
          '[DatabaseBackup] GlobalStates import result: added=${gsResult.added}, updated=${gsResult.updated}, skipped=${gsResult.skipped}');
    }
    await DatabaseBackupV15Adapter(_db).importData(
      data,
      overwriteExisting: mode != ImportMode.addNewOnly,
    );

    // B-9: Keep the vault's backup sequence strictly monotonic on restore.
    final incomingSeq = _extractBackupSequence(data);
    if (incomingSeq != null) {
      final localSeq = await readBackupSequence();
      if (incomingSeq > localSeq) {
        await _writeBackupSequence(incomingSeq);
      }
    }

    return result;
  }

  Future<_ImportEntityResult> _importCharacters(
      Map<String, dynamic> data, ImportMode mode) async {
    int added = 0, updated = 0, skipped = 0;

    debugPrint(
        '[DatabaseBackup] _importCharacters: Processing ${data.length} character entries');

    for (final entry in data.entries) {
      try {
        final json = entry.value as Map<String, dynamic>;
        final id = json['id']?.toString() ?? entry.key;

        final existing = await (_db.select(_db.characters)
              ..where((t) => t.id.equals(id)))
            .getSingleOrNull();

        if (existing == null) {
          // Add new
          await _db.into(_db.characters).insert(Character.fromJson(json));
          added++;
        } else if (mode == ImportMode.replace) {
          // Replace
          await (_db.update(_db.characters)..where((t) => t.id.equals(id)))
              .write(Character.fromJson(json).toCompanion(true));
          updated++;
        } else if (mode == ImportMode.merge) {
          // Merge - newer wins
          final backupTime = _parseDateTime(json['modifiedAt']);
          if (backupTime != null && backupTime.isAfter(existing.modifiedAt)) {
            await (_db.update(_db.characters)..where((t) => t.id.equals(id)))
                .write(Character.fromJson(json).toCompanion(true));
            updated++;
          } else {
            skipped++;
          }
        } else {
          skipped++;
        }
      } catch (e, stackTrace) {
        debugPrint(
            '[DatabaseBackup] Error importing character ${entry.key}: $e');
        debugPrint('[DatabaseBackup] Stack trace: $stackTrace');
        skipped++;
      }
    }

    debugPrint(
        '[DatabaseBackup] _importCharacters completed: added=$added, updated=$updated, skipped=$skipped');
    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<_ImportEntityResult> _importChats(
      Map<String, dynamic> data, ImportMode mode) async {
    int added = 0, updated = 0, skipped = 0;
    int fkSkipped = 0;

    debugPrint(
        '[DatabaseBackup] _importChats: Processing ${data.length} chat entries');

    for (final entry in data.entries) {
      final json = entry.value as Map<String, dynamic>;
      final id = json['id']?.toString() ?? entry.key;
      // Support both camelCase (JSON export) and snake_case formats
      final characterId =
          (json['characterId'] ?? json['character_id'])?.toString();

      // Check if the referenced character exists (foreign key constraint)
      if (characterId != null) {
        final characterExists = await (_db.select(_db.characters)
              ..where((t) => t.id.equals(characterId)))
            .getSingleOrNull();
        if (characterExists == null) {
          // Skip this chat if the character doesn't exist
          debugPrint(
              '[DatabaseBackup] Skipping chat $id: character_id $characterId not found');
          skipped++;
          fkSkipped++;
          continue;
        }
      }

      try {
        final existing = await (_db.select(_db.chats)
              ..where((t) => t.id.equals(id)))
            .getSingleOrNull();

        if (existing == null) {
          await _db.into(_db.chats).insert(Chat.fromJson(json));
          added++;
        } else if (mode == ImportMode.replace) {
          await (_db.update(_db.chats)..where((t) => t.id.equals(id)))
              .write(Chat.fromJson(json).toCompanion(true));
          updated++;
        } else if (mode == ImportMode.merge) {
          final backupTime = _parseDateTime(json['updatedAt']);
          if (backupTime != null && backupTime.isAfter(existing.updatedAt)) {
            await (_db.update(_db.chats)..where((t) => t.id.equals(id)))
                .write(Chat.fromJson(json).toCompanion(true));
            updated++;
          } else {
            skipped++;
          }
        } else {
          skipped++;
        }
      } catch (e) {
        // If insert/update fails (e.g., due to constraint), skip this item
        debugPrint('[DatabaseBackup] Error importing chat $id: $e');
        skipped++;
      }
    }

    debugPrint(
        '[DatabaseBackup] _importChats completed: added=$added, updated=$updated, skipped=$skipped (FK skipped=$fkSkipped)');
    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<_ImportEntityResult> _importMessages(
      Map<String, dynamic> data, ImportMode mode) async {
    int added = 0, updated = 0, skipped = 0;
    int fkSkipped = 0;

    debugPrint(
        '[DatabaseBackup] _importMessages: Processing ${data.length} message entries');

    for (final entry in data.entries) {
      final json = entry.value as Map<String, dynamic>;
      final id = json['id']?.toString() ?? entry.key;
      // Support both camelCase (JSON export) and snake_case formats
      final chatId = (json['chatId'] ?? json['chat_id'])?.toString();

      // Check if the referenced chat exists (foreign key constraint)
      if (chatId != null) {
        final chatExists = await (_db.select(_db.chats)
              ..where((t) => t.id.equals(chatId)))
            .getSingleOrNull();
        if (chatExists == null) {
          // Skip this message if the chat doesn't exist
          if (fkSkipped < 5) {
            debugPrint(
                '[DatabaseBackup] Skipping message $id: chat_id $chatId not found');
          } else if (fkSkipped == 5) {
            debugPrint('[DatabaseBackup] ... suppressing further FK skip logs');
          }
          skipped++;
          fkSkipped++;
          continue;
        }
      }

      final rawAttachments = json['attachmentsJson'] ?? json['attachments_json'];
      final sanitizedAttachmentsJson = _sanitizeRestoredAttachmentsJson(
        rawAttachments is String ? rawAttachments : null,
      );
      final sanitizedJson = <String, dynamic>{
        ...json,
        if (json.containsKey('attachmentsJson'))
          'attachmentsJson': sanitizedAttachmentsJson,
        if (json.containsKey('attachments_json'))
          'attachments_json': sanitizedAttachmentsJson,
      };

      final existing = await (_db.select(_db.messages)
            ..where((t) => t.id.equals(id)))
          .getSingleOrNull();

      try {
        if (existing == null) {
          await _db.into(_db.messages).insert(Message.fromJson(sanitizedJson));
          added++;
        } else if (mode == ImportMode.replace) {
          await (_db.update(_db.messages)..where((t) => t.id.equals(id)))
              .write(Message.fromJson(sanitizedJson).toCompanion(true));
          updated++;
        } else if (mode == ImportMode.merge) {
          final backupTime = _parseDateTime(json['timestamp']);
          if (backupTime != null && backupTime.isAfter(existing.timestamp)) {
            await (_db.update(_db.messages)..where((t) => t.id.equals(id)))
                .write(Message.fromJson(sanitizedJson).toCompanion(true));
            updated++;
          } else {
            skipped++;
          }
        } else {
          skipped++;
        }
      } catch (e) {
        // If insert/update fails (e.g., due to constraint), skip this item
        debugPrint('[DatabaseBackup] Error importing message $id: $e');
        skipped++;
      }
    }

    debugPrint(
        '[DatabaseBackup] _importMessages completed: added=$added, updated=$updated, skipped=$skipped (FK skipped=$fkSkipped)');
    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<_ImportEntityResult> _importWorldInfos(
      Map<String, dynamic> data, ImportMode mode) async {
    int added = 0, updated = 0, skipped = 0;

    for (final entry in data.entries) {
      final json = entry.value as Map<String, dynamic>;
      final id = json['id']?.toString() ?? entry.key;

      final existing = await (_db.select(_db.worldInfos)
            ..where((t) => t.id.equals(id)))
          .getSingleOrNull();

      if (existing == null) {
        await _db.into(_db.worldInfos).insert(WorldInfo.fromJson(json));
        added++;
      } else if (mode == ImportMode.replace) {
        await (_db.update(_db.worldInfos)..where((t) => t.id.equals(id)))
            .write(WorldInfo.fromJson(json).toCompanion(true));
        updated++;
      } else if (mode == ImportMode.merge) {
        final backupTime = _parseDateTime(json['modifiedAt']);
        if (backupTime != null && backupTime.isAfter(existing.modifiedAt)) {
          await (_db.update(_db.worldInfos)..where((t) => t.id.equals(id)))
              .write(WorldInfo.fromJson(json).toCompanion(true));
          updated++;
        } else {
          skipped++;
        }
      } else {
        skipped++;
      }
    }

    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<void> _importWorldInfoEntries(
      Map<String, dynamic> data, ImportMode mode) async {
    for (final entry in data.entries) {
      final json = entry.value as Map<String, dynamic>;
      final id = json['id']?.toString() ?? entry.key;
      // Support both camelCase (JSON export) and snake_case formats
      final worldInfoId =
          (json['worldInfoId'] ?? json['world_info_id'])?.toString();

      // Check if the referenced world info exists (foreign key constraint)
      if (worldInfoId != null) {
        final worldInfoExists = await (_db.select(_db.worldInfos)
              ..where((t) => t.id.equals(worldInfoId)))
            .getSingleOrNull();
        if (worldInfoExists == null) {
          // Skip this entry if the world info doesn't exist
          continue;
        }
      }

      try {
        final existing = await (_db.select(_db.worldInfoEntries)
              ..where((t) => t.id.equals(id)))
            .getSingleOrNull();

        if (existing == null) {
          await _db
              .into(_db.worldInfoEntries)
              .insert(WorldInfoEntry.fromJson(json));
        } else if (mode == ImportMode.replace) {
          await (_db.update(_db.worldInfoEntries)
                ..where((t) => t.id.equals(id)))
              .write(WorldInfoEntry.fromJson(json).toCompanion(true));
        }
      } catch (e) {
        // Skip if constraint fails
      }
    }
  }

  Future<_ImportEntityResult> _importTags(
      Map<String, dynamic> data, ImportMode mode) async {
    int added = 0, updated = 0, skipped = 0;

    for (final entry in data.entries) {
      final json = entry.value as Map<String, dynamic>;
      final id = json['id']?.toString() ?? entry.key;

      final existing = await (_db.select(_db.tags)
            ..where((t) => t.id.equals(id)))
          .getSingleOrNull();

      if (existing == null) {
        await _db.into(_db.tags).insert(Tag.fromJson(json));
        added++;
      } else if (mode == ImportMode.replace) {
        await (_db.update(_db.tags)..where((t) => t.id.equals(id)))
            .write(Tag.fromJson(json).toCompanion(true));
        updated++;
      } else {
        skipped++;
      }
    }

    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<void> _importCharacterTags(List<dynamic> data, ImportMode mode) async {
    for (final item in data) {
      final json = item as Map<String, dynamic>;
      final characterId = json['characterId']?.toString();
      final tagId = json['tagId']?.toString();
      if (characterId == null || tagId == null) continue;

      final existing = await (_db.select(_db.characterTags)
            ..where((t) =>
                t.characterId.equals(characterId) & t.tagId.equals(tagId)))
          .getSingleOrNull();

      if (existing == null) {
        await _db.into(_db.characterTags).insert(
              CharacterTagsCompanion.insert(
                  characterId: characterId, tagId: tagId),
            );
      }
    }
  }

  Future<_ImportEntityResult> _importGroups(
      Map<String, dynamic> data, ImportMode mode) async {
    int added = 0, updated = 0, skipped = 0;

    for (final entry in data.entries) {
      final json = entry.value as Map<String, dynamic>;
      final id = json['id']?.toString() ?? entry.key;

      final existing = await (_db.select(_db.groups)
            ..where((t) => t.id.equals(id)))
          .getSingleOrNull();

      if (existing == null) {
        await _db.into(_db.groups).insert(Group.fromJson(json));
        added++;
      } else if (mode == ImportMode.replace) {
        await (_db.update(_db.groups)..where((t) => t.id.equals(id)))
            .write(Group.fromJson(json).toCompanion(true));
        updated++;
      } else if (mode == ImportMode.merge) {
        final backupTime = _parseDateTime(json['modifiedAt']);
        if (backupTime != null && backupTime.isAfter(existing.modifiedAt)) {
          await (_db.update(_db.groups)..where((t) => t.id.equals(id)))
              .write(Group.fromJson(json).toCompanion(true));
          updated++;
        } else {
          skipped++;
        }
      } else {
        skipped++;
      }
    }

    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<_ImportEntityResult> _importPersonas(
      Map<String, dynamic> data, ImportMode mode) async {
    int added = 0, updated = 0, skipped = 0;

    for (final entry in data.entries) {
      final json = entry.value as Map<String, dynamic>;
      final id = json['id']?.toString() ?? entry.key;

      final existing = await (_db.select(_db.personas)
            ..where((t) => t.id.equals(id)))
          .getSingleOrNull();

      if (existing == null) {
        await _db.into(_db.personas).insert(Persona.fromJson(json));
        added++;
      } else if (mode == ImportMode.replace) {
        await (_db.update(_db.personas)..where((t) => t.id.equals(id)))
            .write(Persona.fromJson(json).toCompanion(true));
        updated++;
      } else if (mode == ImportMode.merge) {
        final backupTime = _parseDateTime(json['updatedAt']);
        if (backupTime != null && backupTime.isAfter(existing.updatedAt)) {
          await (_db.update(_db.personas)..where((t) => t.id.equals(id)))
              .write(Persona.fromJson(json).toCompanion(true));
          updated++;
        } else {
          skipped++;
        }
      } else {
        skipped++;
      }
    }

    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<_ImportEntityResult> _importLlmConfigs(
    Map<String, dynamic> data,
    ImportMode mode, {
    bool allowEndpointImport = false,
  }) async {
    int added = 0, updated = 0, skipped = 0;

    for (final entry in data.entries) {
      var json = Map<String, dynamic>.from(entry.value as Map);
      final id = json['id']?.toString() ?? entry.key;

      final existing = await (_db.select(_db.llmConfigs)
            ..where((t) => t.id.equals(id)))
          .getSingleOrNull();
      if (!allowEndpointImport) {
        if (existing != null) {
          final incomingProvider = json['provider']?.toString();
          final providerDiffers =
              incomingProvider != null && incomingProvider != existing.provider;
          // Never allow an untrusted backup to redirect an existing endpoint,
          // switch provider, or overwrite a device-local API key.
          json = {
            ...json,
            'endpoint': existing.endpoint,
            'apiKey': existing.apiKey,
            'provider': existing.provider,
            if (providerDiffers) 'model': existing.model,
          };
        } else {
          // UC2-7: When endpoint import is disabled, never insert new untrusted
          // llm_configs rows carrying attacker-chosen endpoints or providers.
          skipped++;
          continue;
        }
      } else if (existing?.apiKey != null && json['apiKey'] == null) {
        final incomingProvider = json['provider']?.toString();
        final sameProvider =
            incomingProvider == null || incomingProvider == existing!.provider;
        if (sameProvider) {
          json = {...json, 'apiKey': existing!.apiKey};
        }
      }

      if (existing == null) {
        await _db.into(_db.llmConfigs).insert(LlmConfig.fromJson(json));
        added++;
      } else if (mode == ImportMode.replace) {
        await (_db.update(_db.llmConfigs)..where((t) => t.id.equals(id)))
            .write(LlmConfig.fromJson(json).toCompanion(true));
        updated++;
      } else if (mode == ImportMode.merge) {
        final backupTime = _parseDateTime(json['modifiedAt']);
        if (backupTime != null && backupTime.isAfter(existing.modifiedAt)) {
          await (_db.update(_db.llmConfigs)..where((t) => t.id.equals(id)))
              .write(LlmConfig.fromJson(json).toCompanion(true));
          updated++;
        } else {
          skipped++;
        }
      } else {
        skipped++;
      }
    }

    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<_ImportEntityResult> _importBookmarks(
      Map<String, dynamic> data, ImportMode mode) async {
    int added = 0, updated = 0, skipped = 0;

    for (final entry in data.entries) {
      final json = entry.value as Map<String, dynamic>;
      final id = json['id']?.toString() ?? entry.key;
      // Support both camelCase (JSON export) and snake_case formats
      final chatId = (json['chatId'] ?? json['chat_id'])?.toString();

      // Check if the referenced chat exists (foreign key constraint)
      if (chatId != null) {
        final chatExists = await (_db.select(_db.chats)
              ..where((t) => t.id.equals(chatId)))
            .getSingleOrNull();
        if (chatExists == null) {
          // Skip this bookmark if the chat doesn't exist
          skipped++;
          continue;
        }
      }

      try {
        final existing = await (_db.select(_db.bookmarks)
              ..where((t) => t.id.equals(id)))
            .getSingleOrNull();

        if (existing == null) {
          await _db.into(_db.bookmarks).insert(Bookmark.fromJson(json));
          added++;
        } else if (mode == ImportMode.replace) {
          await (_db.update(_db.bookmarks)..where((t) => t.id.equals(id)))
              .write(Bookmark.fromJson(json).toCompanion(true));
          updated++;
        } else {
          skipped++;
        }
      } catch (e) {
        // If insert/update fails (e.g., due to constraint), skip this item
        skipped++;
      }
    }

    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  Future<_ImportEntityResult> _importGlobalStates(
    Map<String, dynamic> data,
    ImportMode mode, {
    bool allowEndpointImport = false,
  }) async {
    int added = 0, updated = 0, skipped = 0;

    for (final entry in data.entries) {
      final rawJson = Map<String, dynamic>.from(entry.value as Map);
      final key = rawJson['key']?.toString() ?? entry.key;

      final existing = await (_db.select(_db.globalStates)
            ..where((t) => t.key.equals(key)))
          .getSingleOrNull();

      final sanitizedJson = _sanitizeImportedGlobalState(
        key: key,
        incomingRow: rawJson,
        existingRow: existing,
        allowEndpointImport: allowEndpointImport,
      );
      if (sanitizedJson == null) {
        skipped++;
        continue;
      }

      if (existing == null) {
        await _db
            .into(_db.globalStates)
            .insert(GlobalState.fromJson(sanitizedJson));
        added++;
      } else if (mode == ImportMode.replace) {
        await (_db.update(_db.globalStates)..where((t) => t.key.equals(key)))
            .write(GlobalState.fromJson(sanitizedJson).toCompanion(true));
        updated++;
      } else if (mode == ImportMode.merge) {
        final backupTime = _parseDateTime(sanitizedJson['updatedAt']);
        // If backup is newer or existing has no timestamp, update
        if (backupTime != null && (existing.updatedAt.isBefore(backupTime))) {
          await (_db.update(_db.globalStates)..where((t) => t.key.equals(key)))
              .write(GlobalState.fromJson(sanitizedJson).toCompanion(true));
          updated++;
        } else {
          skipped++;
        }
      } else {
        skipped++;
      }
    }

    return _ImportEntityResult(
        added: added, updated: updated, skipped: skipped);
  }

  /// Computes a security summary of what settings/fields in [data] will be
  /// blocked, pinned, or flagged during restore so the UI can inform the user
  /// before applying changes (S1, S2, S3).
  ///
  /// Accepts either a raw database backup map (`{'globalStates': ...}`) or a
  /// decrypted cloud backup package (`{'data': {...}, 'preferences': ...}`).
  Future<BackupImportSecurityPreview> previewImportSecurityDiff(
    Map<String, dynamic> data, {
    bool allowEndpointImport = false,
  }) async {
    final blockedKeys = <String>[];
    final preservedSettings = <String>[];
    final nonVeniceProfiles = <String>[];
    final blockedPreferenceKeys = <String>[];

    final dbData = data['data'] is Map<String, dynamic>
        ? data['data'] as Map<String, dynamic>
        : data;

    final rawGlobalStates = dbData['globalStates'];
    if (rawGlobalStates is Map) {
      for (final entry in rawGlobalStates.entries) {
        if (entry.value is! Map) continue;
        final row = Map<String, dynamic>.from(entry.value as Map);
        final key = row['key']?.toString() ?? entry.key.toString();
        final rawValue = row['value'];

        if (isBlockedGlobalStateKey(key)) {
          blockedKeys.add(key);
          continue;
        }

        final isSingleLlmConfig =
            key == 'llm_config' || key.startsWith('llm_provider_config_');
        final isConnectionProfiles = key == 'connection_profiles';
        final isServiceConfig = _serviceProtectedFieldsByKey.containsKey(key);
        final isAppSettings = key == 'app_settings';
        final isAiPresets = key == 'ai_custom_presets';
        final isBackground = key == 'global_chat_background' ||
            key.startsWith('character_background_');
        final isPassthrough = allowedPassthroughGlobalStateKeys.contains(key);

        if (!isSingleLlmConfig &&
            !isConnectionProfiles &&
            !isServiceConfig &&
            !isAppSettings &&
            !isAiPresets &&
            !isBackground &&
            !isPassthrough) {
          blockedKeys.add(key);
          continue;
        }

        if (rawValue is! String || rawValue.isEmpty) continue;

        final existing = await (_db.select(_db.globalStates)
              ..where((t) => t.key.equals(key)))
            .getSingleOrNull();
        Map<String, dynamic>? existingMap;
        if (existing != null && existing.value.isNotEmpty) {
          try {
            final dec = jsonDecode(existing.value);
            if (dec is Map<String, dynamic>) existingMap = dec;
          } catch (_) {}
        }

        if (isSingleLlmConfig) {
          try {
            final incoming = jsonDecode(rawValue);
            if (incoming is Map<String, dynamic>) {
              final incomingProvider = incoming['provider']?.toString();
              final existingProvider = existingMap?['provider']?.toString();
              if (!allowEndpointImport) {
                if (key == 'llm_config' &&
                    existingProvider != null &&
                    incomingProvider != null &&
                    incomingProvider != existingProvider) {
                  preservedSettings.add(
                    'Active LLM provider kept as $existingProvider (backup requested $incomingProvider)',
                  );
                } else if (key == 'llm_config' &&
                    existingMap == null &&
                    incomingProvider != null &&
                    incomingProvider != 'venice') {
                  preservedSettings.add(
                    'Active LLM provider kept on Venice E2EE instead of $incomingProvider',
                  );
                }
                if (incoming.containsKey('apiUrl') ||
                    incoming.containsKey('customHeaders') ||
                    incoming.containsKey('openRouterProvider')) {
                  preservedSettings.add(
                    'Local endpoint/credentials preserved for $key',
                  );
                }
              }
              final weakenedFlags = _pinnedTrueVeniceLlmFields
                  .where((f) => incoming[f] == false)
                  .toList();
              if (weakenedFlags.isNotEmpty) {
                preservedSettings.add(
                  'Venice E2EE protections kept enabled (${weakenedFlags.join(', ')})',
                );
              }
            }
          } catch (_) {}
        } else if (isConnectionProfiles) {
          try {
            final incomingList = jsonDecode(rawValue);
            final existingById = <String, Map<String, dynamic>>{};
            if (existing != null && existing.value.isNotEmpty) {
              final existingList = jsonDecode(existing.value);
              if (existingList is List) {
                for (final item in existingList) {
                  if (item is Map<String, dynamic> &&
                      item['id'] != null &&
                      item['config'] is Map<String, dynamic>) {
                    existingById[item['id'].toString()] =
                        item['config'] as Map<String, dynamic>;
                  }
                }
              }
            }
            if (incomingList is List) {
              for (final item in incomingList) {
                if (item is! Map<String, dynamic>) continue;
                final id = item['id']?.toString() ?? '';
                final name = item['name']?.toString() ?? id;
                final cfg = item['config'];
                if (cfg is! Map<String, dynamic>) continue;
                final existingCfg = existingById[id];
                final incomingProvider = cfg['provider']?.toString();
                if (existingCfg != null) {
                  final existingProvider = existingCfg['provider']?.toString();
                  if (!allowEndpointImport &&
                      incomingProvider != null &&
                      existingProvider != null &&
                      incomingProvider != existingProvider) {
                    preservedSettings.add(
                      'Profile "$name" kept provider $existingProvider (backup requested $incomingProvider)',
                    );
                  }
                } else if (incomingProvider != null &&
                    incomingProvider != 'venice') {
                  nonVeniceProfiles.add('$name ($incomingProvider)');
                }
              }
            }
          } catch (_) {}
        } else if (isServiceConfig && !allowEndpointImport) {
          try {
            final incoming = jsonDecode(rawValue);
            if (incoming is Map<String, dynamic>) {
              final protected = _serviceProtectedFieldsByKey[key]!;
              final present =
                  protected.where(incoming.containsKey).toList(growable: false);
              if (present.isNotEmpty) {
                preservedSettings.add(
                  'Local service settings preserved for $key (${present.join(', ')})',
                );
              }
            }
          } catch (_) {}
        } else if (isAppSettings) {
          try {
            final incoming = jsonDecode(rawValue);
            if (incoming is Map<String, dynamic>) {
              _collectAppSettingsNotices(
                incoming: incoming,
                existing: existingMap,
                notices: preservedSettings,
              );
            }
          } catch (_) {}
        } else if (isBackground) {
          try {
            final decoded = jsonDecode(rawValue);
            if (decoded is Map<String, dynamic> &&
                decoded['imageUrl'] is String &&
                (decoded['imageUrl'] as String).trim().isNotEmpty) {
              preservedSettings.add(
                'Remote background image URL stripped from $key',
              );
            }
          } catch (_) {}
        }
      }
    }

    final rawPrefs = data['preferences'];
    if (rawPrefs is Map) {
      for (final entry in rawPrefs.entries) {
        final key = entry.key.toString();
        if (isBlockedGlobalStateKey(key)) {
          blockedPreferenceKeys.add(key);
          continue;
        }
        if (key == 'app_settings' && entry.value is String) {
          try {
            final incoming = jsonDecode(entry.value as String);
            if (incoming is Map<String, dynamic>) {
              _collectAppSettingsNotices(
                incoming: incoming,
                existing: null,
                notices: preservedSettings,
              );
            }
          } catch (_) {}
        } else if ((key == 'global_chat_background' ||
                key.startsWith('character_background_')) &&
            entry.value is String) {
          try {
            final decoded = jsonDecode(entry.value as String);
            if (decoded is Map<String, dynamic> &&
                decoded['imageUrl'] is String &&
                (decoded['imageUrl'] as String).trim().isNotEmpty) {
              preservedSettings.add(
                'Remote background image URL stripped from $key',
              );
            }
          } catch (_) {}
        }
      }
    }

    final localSeq = await readBackupSequence();
    final incomingSeq = _extractBackupSequence(data);
    String? rollbackWarning;
    if (localSeq > 0) {
      if (incomingSeq != null && incomingSeq < localSeq) {
        rollbackWarning =
            'Possible backup rollback: this backup is sequence #$incomingSeq, '
            'which is older than this vault\'s latest sequence #$localSeq.';
      } else if (incomingSeq == null) {
        rollbackWarning =
            'This backup has no sequence number while this vault is at '
            'sequence #$localSeq. Verify it is not an older backup before restoring.';
      }
    }

    return BackupImportSecurityPreview(
      blockedGlobalStateKeys: blockedKeys.toSet().toList(),
      blockedPreferenceKeys: blockedPreferenceKeys.toSet().toList(),
      preservedSecuritySettings: preservedSettings.toSet().toList(),
      newlyImportedNonVeniceProfiles: nonVeniceProfiles.toSet().toList(),
      incomingBackupSequence: incomingSeq,
      localBackupSequence: localSeq > 0 ? localSeq : null,
      rollbackWarning: rollbackWarning,
    );
  }

  static void _collectAppSettingsNotices({
    required Map<String, dynamic> incoming,
    required Map<String, dynamic>? existing,
    required List<String> notices,
  }) {
    final appearance = incoming['chatAppearance'];
    if (appearance is Map && appearance['blockRemoteImages'] == false) {
      final existingAppearance = existing?['chatAppearance'];
      final localBlock = existingAppearance is Map &&
              existingAppearance['blockRemoteImages'] is bool
          ? existingAppearance['blockRemoteImages'] as bool
          : true;
      if (localBlock) {
        notices.add(
          'Remote image blocking kept enabled (backup attempted to disable blockRemoteImages)',
        );
      }
    }
    if (incoming['enableDebugLog'] == true) {
      notices.add('Debug logging setting kept at local value');
    }
    final egressFields = <String>[
      if (incoming['memoryAutoExtractionEnabled'] == true)
        'memoryAutoExtractionEnabled',
      if (incoming['memorySemanticSearchEnabled'] == true)
        'memorySemanticSearchEnabled',
      if (incoming['momentsEnabled'] == true) 'momentsEnabled',
    ];
    if (egressFields.isNotEmpty) {
      notices.add(
        'Memory/Moments toggles kept at local values (${egressFields.join(', ')})',
      );
    }
  }

  /// Sanitizes imported `global_states` rows using an explicit allowlist and
  /// strict security protections (M9, S1, S2, S3):
  /// - Security-critical and unknown keys are blocked (dropped).
  /// - LLM connection configs protect `provider`, `apiUrl`, `apiKey`,
  ///   `customHeaders`, `openRouterProvider`, and pin Venice E2EE flags.
  /// - Service settings protect `provider`, `providerOptions`, `enabled`,
  ///   endpoints, and API keys.
  /// - `app_settings` uses an explicit allowlist, pins `blockRemoteImages`,
  ///   and preserves local debug-log and memory/semantic-search/moments toggles.
  Map<String, dynamic>? _sanitizeImportedGlobalState({
    required String key,
    required Map<String, dynamic> incomingRow,
    required GlobalState? existingRow,
    required bool allowEndpointImport,
  }) {
    if (isBlockedGlobalStateKey(key)) {
      return null;
    }

    final isSingleLlmConfig =
        key == 'llm_config' || key.startsWith('llm_provider_config_');
    final isConnectionProfiles = key == 'connection_profiles';
    final isServiceSecretConfig = _serviceProtectedFieldsByKey.containsKey(key);
    final isAppSettings = key == 'app_settings';
    final isAiCustomPresets = key == 'ai_custom_presets';
    final isChatBackground = key == 'global_chat_background' ||
        key.startsWith('character_background_');

    if (allowedPassthroughGlobalStateKeys.contains(key)) {
      return incomingRow;
    }

    if (!isSingleLlmConfig &&
        !isConnectionProfiles &&
        !isServiceSecretConfig &&
        !isAppSettings &&
        !isAiCustomPresets &&
        !isChatBackground) {
      // Explicit allowlist: unknown or unreviewed keys are dropped (S2).
      return null;
    }

    final rawValue = incomingRow['value'];
    if (rawValue is! String || rawValue.isEmpty) {
      if (isSingleLlmConfig || isConnectionProfiles || isServiceSecretConfig) {
        return allowEndpointImport ? incomingRow : null;
      }
      return null;
    }

    if (isAppSettings) {
      final Object? decodedIncoming;
      try {
        decodedIncoming = jsonDecode(rawValue);
      } catch (_) {
        return null;
      }
      if (decodedIncoming is! Map<String, dynamic>) {
        return null;
      }
      Map<String, dynamic>? existingMap;
      if (existingRow != null && existingRow.value.isNotEmpty) {
        try {
          final decodedExisting = jsonDecode(existingRow.value);
          if (decodedExisting is Map<String, dynamic>) {
            existingMap = decodedExisting;
          }
        } catch (_) {}
      }
      final sanitized = sanitizeAppSettingsMap(
        incoming: decodedIncoming,
        existing: existingMap,
      );
      return <String, dynamic>{
        ...incomingRow,
        'value': jsonEncode(sanitized),
      };
    }

    if (isChatBackground) {
      final sanitizedValue = sanitizeChatBackgroundJson(rawValue);
      if (sanitizedValue == null) return null;
      return <String, dynamic>{
        ...incomingRow,
        'value': sanitizedValue,
      };
    }

    if (isAiCustomPresets) {
      final Object? decodedIncoming;
      try {
        decodedIncoming = jsonDecode(rawValue);
      } catch (_) {
        return null;
      }
      if (decodedIncoming is! List<dynamic>) {
        return null;
      }
      final sanitizedPresets = decodedIncoming.map((dynamic entry) {
        if (entry is! Map<String, dynamic>) return entry;
        final copy = Map<String, dynamic>.from(entry);
        final providerSettings = copy['providerSettings'];
        if (providerSettings is Map<String, dynamic>) {
          copy['providerSettings'] = providerSettings.map((pKey, pVal) {
            if (pVal is Map<String, dynamic>) {
              final cleaned = Map<String, dynamic>.from(pVal)
                ..remove('apiKey')
                ..remove('api_key')
                ..remove('customHeaders')
                ..remove('custom_headers');
              if (!allowEndpointImport) {
                cleaned
                  ..remove('apiUrl')
                  ..remove('api_url');
              }
              return MapEntry(pKey, cleaned);
            }
            return MapEntry(pKey, pVal);
          });
        }
        return copy;
      }).toList();
      return <String, dynamic>{
        ...incomingRow,
        'value': jsonEncode(sanitizedPresets),
      };
    }

    if (isServiceSecretConfig) {
      final Object? decodedIncoming;
      try {
        decodedIncoming = jsonDecode(rawValue);
      } catch (_) {
        return null;
      }
      if (decodedIncoming is! Map<String, dynamic>) {
        return null;
      }
      Map<String, dynamic>? existingMap;
      if (existingRow != null && existingRow.value.isNotEmpty) {
        try {
          final decodedExisting = jsonDecode(existingRow.value);
          if (decodedExisting is Map<String, dynamic>) {
            existingMap = decodedExisting;
          }
        } catch (_) {}
      }
      final sanitized = Map<String, dynamic>.from(decodedIncoming);
      final protectedFields = _serviceProtectedFieldsByKey[key]!;
      final secretFields = _serviceSecretFieldsByKey[key]!;
      if (!allowEndpointImport) {
        for (final field in protectedFields) {
          sanitized.remove(field);
          if (existingMap != null && existingMap.containsKey(field)) {
            sanitized[field] = existingMap[field];
          }
        }
      } else {
        for (final field in secretFields) {
          final incomingVal = sanitized[field];
          final existingVal = existingMap?[field];
          final isEmptyIncoming = incomingVal == null ||
              (incomingVal is String && incomingVal.trim().isEmpty) ||
              (incomingVal is Map && incomingVal.isEmpty);
          if (isEmptyIncoming && existingVal != null) {
            sanitized[field] = existingVal;
          }
        }
      }
      sanitized.remove('customHeaders');
      return <String, dynamic>{
        ...incomingRow,
        'value': jsonEncode(sanitized),
      };
    }

    if (isSingleLlmConfig) {
      final Object? decodedIncoming;
      try {
        decodedIncoming = jsonDecode(rawValue);
      } catch (_) {
        return null;
      }
      if (decodedIncoming is! Map<String, dynamic>) {
        return null;
      }

      Map<String, dynamic>? existingMap;
      if (existingRow != null && existingRow.value.isNotEmpty) {
        try {
          final decodedExisting = jsonDecode(existingRow.value);
          if (decodedExisting is Map<String, dynamic>) {
            existingMap = decodedExisting;
          }
        } catch (_) {
          // Ignore malformed existing row.
        }
      }

      final sanitized = _sanitizeLlmConfigMap(
        incoming: decodedIncoming,
        existing: existingMap,
        allowEndpointImport: allowEndpointImport,
        enforceVeniceDefaultOnFresh: key == 'llm_config',
        protectProviderField: true,
      );
      return <String, dynamic>{
        ...incomingRow,
        'value': jsonEncode(sanitized),
      };
    }

    // connection_profiles
    final Object? decodedIncoming;
    try {
      decodedIncoming = jsonDecode(rawValue);
    } catch (_) {
      return null;
    }
    if (decodedIncoming is! List<dynamic>) {
      return null;
    }

    final existingById = <String, Map<String, dynamic>>{};
    if (existingRow != null && existingRow.value.isNotEmpty) {
      try {
        final decodedExisting = jsonDecode(existingRow.value);
        if (decodedExisting is List<dynamic>) {
          for (final item in decodedExisting) {
            if (item is Map<String, dynamic>) {
              final profileId = item['id']?.toString();
              final config = item['config'];
              if (profileId != null && config is Map<String, dynamic>) {
                existingById[profileId] = config;
              }
            }
          }
        }
      } catch (_) {
        // Ignore malformed existing row.
      }
    }

    final sanitizedProfiles = decodedIncoming.map((dynamic entry) {
      if (entry is! Map<String, dynamic>) return entry;
      final copy = Map<String, dynamic>.from(entry);
      final config = copy['config'];
      if (config is Map<String, dynamic>) {
        final profileId = copy['id']?.toString();
        final existingProfileConfig =
            profileId == null ? null : existingById[profileId];
        copy['config'] = _sanitizeLlmConfigMap(
          incoming: config,
          existing: existingProfileConfig,
          allowEndpointImport: allowEndpointImport,
          enforceVeniceDefaultOnFresh: false,
          protectProviderField: existingProfileConfig != null,
        );
      }
      return copy;
    }).toList();

    return <String, dynamic>{
      ...incomingRow,
      'value': jsonEncode(sanitizedProfiles),
    };
  }

  Map<String, dynamic> _sanitizeLlmConfigMap({
    required Map<String, dynamic> incoming,
    required Map<String, dynamic>? existing,
    required bool allowEndpointImport,
    bool enforceVeniceDefaultOnFresh = false,
    bool protectProviderField = true,
  }) {
    final sanitized = Map<String, dynamic>.from(incoming);
    final incomingProvider = incoming['provider']?.toString();
    final existingProvider = existing?['provider']?.toString();

    if (!allowEndpointImport) {
      for (final field in _protectedLlmGlobalStateFields) {
        if (field == 'provider' && !protectProviderField && existing == null) {
          continue;
        }
        sanitized.remove(field);
        if (existing != null && existing.containsKey(field)) {
          sanitized[field] = existing[field];
        }
      }

      if (existing != null) {
        if (incomingProvider != null &&
            existingProvider != null &&
            incomingProvider != existingProvider) {
          if (existing.containsKey('model')) {
            sanitized['model'] = existing['model'];
          } else {
            sanitized.remove('model');
          }
        }
      } else if (enforceVeniceDefaultOnFresh) {
        sanitized['provider'] = 'venice';
        sanitized['apiUrl'] = _defaultVeniceApiUrl;
        if (incomingProvider != 'venice' ||
            (sanitized['model']?.toString().trim().isEmpty ?? true)) {
          sanitized['model'] = _defaultVeniceE2eeModel;
        }
      }
    } else {
      // Even when endpoint import is explicitly approved, never overwrite a
      // device-local API key with an empty/redacted imported key for the same
      // provider, and never carry a key across a provider switch.
      final incomingKey = sanitized['apiKey']?.toString().trim() ?? '';
      final existingKey = existing?['apiKey']?.toString().trim() ?? '';
      final sameProvider = existingProvider == null ||
          incomingProvider == null ||
          existingProvider == incomingProvider;
      if (incomingKey.isEmpty && existingKey.isNotEmpty && sameProvider) {
        sanitized['apiKey'] = existing!['apiKey'];
      }
      if (existing != null && existing.containsKey('customHeaders')) {
        sanitized['customHeaders'] = existing['customHeaders'];
      } else {
        sanitized.remove('customHeaders');
      }
    }

    // Pin Venice E2EE security flags to true so backups can never weaken them.
    final effectiveProvider = sanitized['provider']?.toString();
    final shouldPinVeniceFlags = effectiveProvider == 'venice' ||
        _pinnedTrueVeniceLlmFields.any(
          (f) => sanitized.containsKey(f) || (existing?.containsKey(f) ?? false),
        );
    if (shouldPinVeniceFlags) {
      for (final flag in _pinnedTrueVeniceLlmFields) {
        sanitized[flag] = true;
      }
    }

    return sanitized;
  }
}

/// Summary of security-relevant settings that will be skipped, pinned, or
/// flagged when importing a backup (S1, S2, S3).
class BackupImportSecurityPreview {
  final List<String> blockedGlobalStateKeys;
  final List<String> blockedPreferenceKeys;
  final List<String> preservedSecuritySettings;
  final List<String> newlyImportedNonVeniceProfiles;
  final int? incomingBackupSequence;
  final int? localBackupSequence;
  final String? rollbackWarning;

  const BackupImportSecurityPreview({
    this.blockedGlobalStateKeys = const <String>[],
    this.blockedPreferenceKeys = const <String>[],
    this.preservedSecuritySettings = const <String>[],
    this.newlyImportedNonVeniceProfiles = const <String>[],
    this.incomingBackupSequence,
    this.localBackupSequence,
    this.rollbackWarning,
  });

  bool get isPotentialRollback => rollbackWarning != null;

  bool get hasSecurityNotices =>
      isPotentialRollback ||
      blockedGlobalStateKeys.isNotEmpty ||
      blockedPreferenceKeys.isNotEmpty ||
      preservedSecuritySettings.isNotEmpty ||
      newlyImportedNonVeniceProfiles.isNotEmpty;

  List<String> get summaryLines => <String>[
        if (rollbackWarning != null) rollbackWarning!,
        if (blockedGlobalStateKeys.isNotEmpty)
          'Skipped protected settings: ${blockedGlobalStateKeys.join(', ')}',
        if (blockedPreferenceKeys.isNotEmpty)
          'Skipped protected preferences: ${blockedPreferenceKeys.join(', ')}',
        ...preservedSecuritySettings,
        if (newlyImportedNonVeniceProfiles.isNotEmpty)
          'New non-Venice connection profiles (without endpoints/keys): ${newlyImportedNonVeniceProfiles.join(', ')}',
      ];
}

/// Import mode
enum ImportMode {
  /// Replace all existing data with backup data
  replace,

  /// Merge backup data with existing data (newer wins)
  merge,

  /// Only add new items, skip existing
  addNewOnly,
}

/// Result of importing a single entity type
class _ImportEntityResult {
  final int added;
  final int updated;
  final int skipped;

  _ImportEntityResult({
    required this.added,
    required this.updated,
    required this.skipped,
  });
}

/// Result of a full import operation
class ImportResult {
  int charactersAdded = 0;
  int charactersUpdated = 0;
  int charactersSkipped = 0;

  int chatsAdded = 0;
  int chatsUpdated = 0;
  int chatsSkipped = 0;

  int messagesAdded = 0;
  int messagesUpdated = 0;
  int messagesSkipped = 0;

  int worldInfosAdded = 0;
  int worldInfosUpdated = 0;
  int worldInfosSkipped = 0;

  int groupsAdded = 0;
  int groupsUpdated = 0;
  int groupsSkipped = 0;

  int personasAdded = 0;
  int personasUpdated = 0;
  int personasSkipped = 0;

  int llmConfigsAdded = 0;
  int llmConfigsUpdated = 0;
  int llmConfigsSkipped = 0;

  int tagsAdded = 0;
  int tagsUpdated = 0;
  int tagsSkipped = 0;

  int bookmarksAdded = 0;
  int bookmarksUpdated = 0;
  int bookmarksSkipped = 0;

  int get totalAdded =>
      charactersAdded +
      chatsAdded +
      messagesAdded +
      worldInfosAdded +
      groupsAdded +
      personasAdded +
      llmConfigsAdded +
      tagsAdded +
      bookmarksAdded;

  int get totalUpdated =>
      charactersUpdated +
      chatsUpdated +
      messagesUpdated +
      worldInfosUpdated +
      groupsUpdated +
      personasUpdated +
      llmConfigsUpdated +
      tagsUpdated +
      bookmarksUpdated;

  int get totalSkipped =>
      charactersSkipped +
      chatsSkipped +
      messagesSkipped +
      worldInfosSkipped +
      groupsSkipped +
      personasSkipped +
      llmConfigsSkipped +
      tagsSkipped +
      bookmarksSkipped;

  @override
  String toString() {
    return 'ImportResult(added: $totalAdded, updated: $totalUpdated, skipped: $totalSkipped)';
  }
}
