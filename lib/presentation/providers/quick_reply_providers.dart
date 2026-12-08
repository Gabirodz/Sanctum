import 'dart:async';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/core/security/vault_secret_settings_store.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:shared_preferences/shared_preferences.dart';
import '../../data/models/quick_reply.dart';
import 'settings_providers.dart';

const String _quickReplyConfigKey = 'quick_reply_config';

/// Provider for quick reply configuration
final quickReplyConfigProvider = StateNotifierProvider<QuickReplyConfigNotifier, QuickReplyConfig>((ref) {
  final prefs = ref.watch(sharedPreferencesProvider);
  AppDatabase? db;
  try {
    db = ref.watch(databaseProvider);
  } on UnimplementedError {
    db = null;
  }
  return QuickReplyConfigNotifier(prefs, db: db);
});

/// Notifier for managing quick reply configuration (stored in SQLCipher vault, UC2-3)
class QuickReplyConfigNotifier extends StateNotifier<QuickReplyConfig> {
  final SharedPreferences _prefs;
  final AppDatabase? _db;

  QuickReplyConfigNotifier(this._prefs, {AppDatabase? db})
      : _db = db,
        super(QuickReplyConfig.defaultConfig) {
    unawaited(_loadConfig());
  }

  Future<void> _loadConfig() async {
    final jsonString = await VaultSecretSettingsStore.readVaultString(
      storageKey: _quickReplyConfigKey,
      db: _db,
      prefs: _prefs,
    );
    if (!mounted) return;
    if (jsonString != null) {
      try {
        state = QuickReplyConfig.fromJsonString(jsonString);
      } catch (e) {
        // If parsing fails, use default config
        state = QuickReplyConfig.defaultConfig;
      }
    } else {
      // First time - save default config
      await _saveConfig();
    }
  }

  Future<void> _saveConfig() async {
    await VaultSecretSettingsStore.writeVaultString(
      storageKey: _quickReplyConfigKey,
      value: state.toJsonString(),
      db: _db,
      prefs: _prefs,
    );
  }

  /// Add a new quick reply
  Future<void> addReply(QuickReply reply) async {
    state = state.addReply(reply);
    await _saveConfig();
  }

  /// Update an existing quick reply
  Future<void> updateReply(QuickReply reply) async {
    state = state.updateReply(reply);
    await _saveConfig();
  }

  /// Remove a quick reply
  Future<void> removeReply(String id) async {
    state = state.removeReply(id);
    await _saveConfig();
  }

  /// Reorder replies
  Future<void> reorder(int oldIndex, int newIndex) async {
    state = state.reorder(oldIndex, newIndex);
    await _saveConfig();
  }

  /// Toggle a reply's enabled state
  Future<void> toggleReply(String id) async {
    state = state.toggleReply(id);
    await _saveConfig();
  }

  /// Toggle showing quick replies
  Future<void> toggleShowQuickReplies() async {
    state = state.copyWith(showQuickReplies: !state.showQuickReplies);
    await _saveConfig();
  }

  /// Toggle position (above/below input)
  Future<void> togglePosition() async {
    state = state.copyWith(showAboveInput: !state.showAboveInput);
    await _saveConfig();
  }

  /// Reset to default configuration
  Future<void> resetToDefault() async {
    state = QuickReplyConfig.defaultConfig;
    await _saveConfig();
  }
}

/// Provider for enabled quick replies only
final enabledQuickRepliesProvider = Provider<List<QuickReply>>((ref) {
  final config = ref.watch(quickReplyConfigProvider);
  return config.enabledReplies;
});

/// Provider for whether quick replies should be shown
final showQuickRepliesProvider = Provider<bool>((ref) {
  final config = ref.watch(quickReplyConfigProvider);
  return config.showQuickReplies;
});