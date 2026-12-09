import 'dart:async';
import 'dart:convert';
import 'package:drift/drift.dart' as drift;
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:uuid/uuid.dart';
import '../../data/models/ai_preset.dart';
import '../../data/models/prompt_manager.dart';
import 'settings_providers.dart';
import 'prompt_manager_providers.dart';
import 'instruct_providers.dart';
import '../../domain/services/llm_service.dart';

const _customPresetsKey = 'ai_custom_presets';
const _activePresetIdKey = 'ai_active_preset_id';

/// Summary of endpoint changes proposed by an [AIPreset] before applying (R5).
class PresetEndpointInspection {
  /// Provider -> proposed HTTPS URL that differs from the current endpoint.
  final Map<String, String> pendingHttpsChanges;

  /// Provider -> proposed non-HTTPS or malformed URL that will be rejected.
  final Map<String, String> rejectedInsecureUrls;

  const PresetEndpointInspection({
    this.pendingHttpsChanges = const {},
    this.rejectedInsecureUrls = const {},
  });

  bool get hasPendingHttpsChanges => pendingHttpsChanges.isNotEmpty;
  bool get hasRejectedInsecureUrls => rejectedInsecureUrls.isNotEmpty;
}

/// Summary of an LLM provider change proposed by an [AIPreset] (S28).
class PresetProviderSwitchInfo {
  final LLMProvider currentProvider;
  final LLMProvider targetProvider;

  const PresetProviderSwitchInfo({
    required this.currentProvider,
    required this.targetProvider,
  });

  bool get disablesE2ee => currentProvider.isE2ee && !targetProvider.isE2ee;

  bool get switchesAwayFromVenice =>
      currentProvider == LLMProvider.venice &&
      targetProvider != LLMProvider.venice;
}

/// Provider for custom AI presets
final aiCustomPresetsProvider =
    StateNotifierProvider<AICustomPresetsNotifier, List<AIPreset>>((ref) {
  final prefs = ref.watch(sharedPreferencesProvider);
  AppDatabase? db;
  try {
    db = ref.watch(databaseProvider);
  } on UnimplementedError {
    db = null;
  }
  return AICustomPresetsNotifier(prefs, db: db);
});

class AICustomPresetsNotifier extends StateNotifier<List<AIPreset>> {
  final SharedPreferences _prefs;
  final AppDatabase? _db;
  late final Future<void> ready;

  AICustomPresetsNotifier(this._prefs, {AppDatabase? db})
      : _db = db,
        super([]) {
    ready = _loadAndScrub();
  }

  Future<void> _loadAndScrub() async {
    String? raw;
    var loadedFromPrefs = false;

    final db = _db;
    if (db != null) {
      try {
        final row = await (db.select(db.globalStates)
              ..where((t) => t.key.equals(_customPresetsKey)))
            .getSingleOrNull();
        raw = row?.value;
      } catch (_) {
        raw = null;
      }
    }

    final legacyPrefsJson = _prefs.getString(_customPresetsKey);
    if (raw == null && legacyPrefsJson != null) {
      raw = legacyPrefsJson;
      loadedFromPrefs = true;
    }

    if (raw != null) {
      try {
        final list = jsonDecode(raw) as List<dynamic>;
        final sanitizedList = list
            .whereType<Map<String, dynamic>>()
            .map((e) => AIPreset.fromJson(e).sanitized())
            .toList();
        state = sanitizedList;

        final sanitizedEncoded =
            jsonEncode(sanitizedList.map((p) => p.toJson()).toList());
        if (db != null) {
          // Persist scrubbed presets in encrypted DB and scrub plaintext prefs.
          if (loadedFromPrefs || sanitizedEncoded != raw) {
            await _writeDb(db, sanitizedEncoded);
          }
          if (legacyPrefsJson != null) {
            await _prefs.remove(_customPresetsKey);
          }
        } else if (legacyPrefsJson != null &&
            sanitizedEncoded != legacyPrefsJson) {
          // Even without DB, scrub any legacy secrets from SharedPreferences.
          await _prefs.setString(_customPresetsKey, sanitizedEncoded);
        }
      } catch (_) {
        state = [];
      }
    } else if (db != null && legacyPrefsJson != null) {
      await _prefs.remove(_customPresetsKey);
    }
  }

  Future<void> _writeDb(AppDatabase db, String encoded) async {
    await db.into(db.globalStates).insert(
          GlobalStatesCompanion(
            key: const drift.Value(_customPresetsKey),
            value: drift.Value(encoded),
            updatedAt: drift.Value(DateTime.now()),
          ),
          mode: drift.InsertMode.insertOrReplace,
        );
  }

  Future<void> _save() async {
    final sanitizedState = state.map((p) => p.sanitized()).toList();
    state = sanitizedState;
    final encoded = jsonEncode(sanitizedState.map((p) => p.toJson()).toList());
    final db = _db;
    if (db != null) {
      await _writeDb(db, encoded);
      if (_prefs.containsKey(_customPresetsKey)) {
        await _prefs.remove(_customPresetsKey);
      }
      return;
    }
    await _prefs.setString(_customPresetsKey, encoded);
  }

  /// Add a new custom preset (always scrubbed of secrets)
  Future<void> addPreset(AIPreset preset) async {
    await ready;
    state = [...state, preset.sanitized()];
    await _save();
  }

  /// Update an existing preset (always scrubbed of secrets)
  Future<void> updatePreset(AIPreset preset) async {
    await ready;
    final clean = preset.sanitized();
    state = state.map((p) => p.id == clean.id ? clean : p).toList();
    await _save();
  }

  /// Delete a preset
  Future<void> deletePreset(String id) async {
    await ready;
    state = state.where((p) => p.id != id).toList();
    await _save();
  }

  /// Import a preset from JSON (supports both SillyTavern and NativeTavern formats;
  /// strips any embedded secrets).
  Future<AIPreset> importPreset(Map<String, dynamic> json) async {
    final id = const Uuid().v4();
    final preset = AIPreset.fromExportJson(json, id).sanitized();
    await addPreset(preset);
    return preset;
  }
}

/// Provider for all AI presets (built-in + custom)
/// Custom presets with the same ID as a built-in one will override it.
final allAIPresetsProvider = Provider<List<AIPreset>>((ref) {
  final customPresets = ref.watch(aiCustomPresetsProvider);
  final customIds = customPresets.map((p) => p.id).toSet();
  // Built-in presets that haven't been overridden by custom versions
  final nonOverriddenBuiltIn =
      BuiltInAIPresets.all.where((p) => !customIds.contains(p.id));
  return [...nonOverriddenBuiltIn, ...customPresets];
});

/// Active AI preset ID provider
final activeAIPresetIdProvider =
    StateNotifierProvider<ActiveAIPresetIdNotifier, String?>((ref) {
  final prefs = ref.watch(sharedPreferencesProvider);
  return ActiveAIPresetIdNotifier(prefs);
});

class ActiveAIPresetIdNotifier extends StateNotifier<String?> {
  final SharedPreferences _prefs;

  ActiveAIPresetIdNotifier(this._prefs) : super(null) {
    state = _prefs.getString(_activePresetIdKey);
  }

  Future<void> setActivePreset(String? id) async {
    state = id;
    if (id != null) {
      await _prefs.setString(_activePresetIdKey, id);
    } else {
      await _prefs.remove(_activePresetIdKey);
    }
  }
}

/// Provider for the currently active AI preset
final activeAIPresetProvider = Provider<AIPreset?>((ref) {
  final activeId = ref.watch(activeAIPresetIdProvider);
  if (activeId == null) return null;

  final allPresets = ref.watch(allAIPresetsProvider);
  try {
    return allPresets.firstWhere((p) => p.id == activeId);
  } catch (_) {
    return null;
  }
});

/// AI Preset Manager - handles applying presets and creating from current settings
class AIPresetManager {
  final Ref _ref;

  AIPresetManager(this._ref);

  /// Save current settings back to the currently active preset.
  /// This ensures user changes (e.g., API URL modifications) are preserved
  /// when switching between presets.
  Future<void> _saveCurrentToActivePreset() async {
    final activeId = _ref.read(activeAIPresetIdProvider);
    if (activeId == null) return;

    // Find the active preset (could be custom or built-in)
    final allPresets = _ref.read(allAIPresetsProvider);
    final activePreset = allPresets.where((p) => p.id == activeId).firstOrNull;
    if (activePreset == null) return;

    // Capture current settings WITHOUT API keys or secrets (R5).
    final llmConfig = _ref.read(llmConfigProvider);
    final llmNotifier = _ref.read(llmConfigProvider.notifier);
    final promptConfig = _ref.read(promptManagerProvider);
    final instructTemplateId = _ref.read(activeInstructTemplateIdProvider);
    final allProviderConfigs = AIPreset.sanitizeProviderSettings(
      await llmNotifier.getAllProviderConfigs(includeSecrets: false),
    );

    final updatedPreset = AIPreset(
      id: activeId,
      name: activePreset.name,
      description: activePreset.description,
      isBuiltIn: false, // Once saved to custom storage, it's no longer built-in
      createdAt: activePreset.createdAt,
      updatedAt: DateTime.now(),
      generationSettings: GenerationPreset(
        temperature: llmConfig.temperature,
        topP: llmConfig.topP,
        topK: llmConfig.topK,
        minP: llmConfig.minP,
        typicalP: llmConfig.typicalP,
        repetitionPenalty: llmConfig.repetitionPenalty,
        repetitionPenaltyRange: llmConfig.repetitionPenaltyRange,
        frequencyPenalty: llmConfig.frequencyPenalty,
        presencePenalty: llmConfig.presencePenalty,
        tailFreeSampling: llmConfig.tailFreeSampling,
        topA: llmConfig.topA,
        mirostatMode: llmConfig.mirostatMode,
        mirostatTau: llmConfig.mirostatTau,
        mirostatEta: llmConfig.mirostatEta,
        maxTokens: llmConfig.maxTokens,
        stopSequences: llmConfig.stopSequences,
        seed: llmConfig.seed,
        streamEnabled: llmConfig.streamEnabled,
      ),
      promptManagerConfig: promptConfig,
      instructTemplateId: instructTemplateId,
      provider: llmConfig.provider.name,
      providerSettings: allProviderConfigs,
    );

    // Check if already exists in custom presets
    final customPresets = _ref.read(aiCustomPresetsProvider);
    final existsInCustom = customPresets.any((p) => p.id == activeId);

    if (existsInCustom) {
      await _ref
          .read(aiCustomPresetsProvider.notifier)
          .updatePreset(updatedPreset);
    } else {
      // First time saving a built-in preset — add to custom presets
      await _ref
          .read(aiCustomPresetsProvider.notifier)
          .addPreset(updatedPreset);
    }
  }

  /// Inspects whether [preset] proposes any `apiUrl` changes relative to the
  /// current provider configs, separating valid HTTPS overrides (which require
  /// explicit user confirmation showing the host) from insecure non-HTTPS URLs
  /// (which are always blocked).
  Future<PresetEndpointInspection> inspectEndpointChanges(
      AIPreset preset) async {
    final settings = preset.providerSettings;
    if (settings == null || settings.isEmpty) {
      return const PresetEndpointInspection();
    }

    final llmNotifier = _ref.read(llmConfigProvider.notifier);
    final currentConfigs =
        await llmNotifier.getAllProviderConfigs(includeSecrets: false);
    final pendingHttps = <String, String>{};
    final rejectedInsecure = <String, String>{};

    for (final entry in settings.entries) {
      final proposedRaw = (entry.value['apiUrl'] as String?)?.trim() ?? '';
      if (proposedRaw.isEmpty) continue;
      final currentRaw =
          (currentConfigs[entry.key]?['apiUrl'] as String?)?.trim() ?? '';

      if (_sameEndpointUrl(proposedRaw, currentRaw)) continue;

      if (AIPreset.isValidHttpsPresetUrl(proposedRaw)) {
        pendingHttps[entry.key] = proposedRaw;
      } else {
        rejectedInsecure[entry.key] = proposedRaw;
      }
    }

    return PresetEndpointInspection(
      pendingHttpsChanges: pendingHttps,
      rejectedInsecureUrls: rejectedInsecure,
    );
  }

  static bool _sameEndpointUrl(String a, String b) {
    if (a == b) return true;
    final ua = Uri.tryParse(a);
    final ub = Uri.tryParse(b);
    if (ua == null || ub == null) return false;
    final pa = ua.path.replaceAll(RegExp(r'/+$'), '');
    final pb = ub.path.replaceAll(RegExp(r'/+$'), '');
    return ua.scheme.toLowerCase() == ub.scheme.toLowerCase() &&
        ua.host.toLowerCase() == ub.host.toLowerCase() &&
        ua.port == ub.port &&
        pa == pb;
  }

  /// Resolves [providerName] to a recognized [LLMProvider], returning `null`
  /// for unknown/empty names instead of falling back to OpenAI (S28).
  static LLMProvider? resolvePresetProvider(String? providerName) {
    if (providerName == null) return null;
    final trimmed = providerName.trim();
    if (trimmed.isEmpty) return null;
    for (final provider in LLMProvider.values) {
      if (provider.name == trimmed) return provider;
    }
    return null;
  }

  /// Inspects whether applying [preset] would switch the active LLM provider
  /// to a different recognized provider (S28).
  PresetProviderSwitchInfo? inspectProviderSwitch(AIPreset preset) {
    final targetProvider = resolvePresetProvider(preset.provider);
    if (targetProvider == null) return null;
    final currentProvider = _ref.read(llmConfigProvider).provider;
    if (targetProvider == currentProvider) return null;
    return PresetProviderSwitchInfo(
      currentProvider: currentProvider,
      targetProvider: targetProvider,
    );
  }

  /// Apply an AI preset to current settings.
  ///
  /// Endpoint (`apiUrl`) changes are blocked by default unless explicitly
  /// confirmed via [allowApiUrlOverride] or [approvedApiUrlProviders] (R5).
  /// Unknown `preset.provider` values are ignored rather than falling back to
  /// OpenAI, and provider switches can be gated via [allowProviderSwitch] (S28).
  Future<void> applyPreset(
    AIPreset preset, {
    bool allowApiUrlOverride = false,
    Set<String>? approvedApiUrlProviders,
    bool allowProviderSwitch = true,
  }) async {
    // Auto-save current settings to the currently active custom preset
    // so that user changes are not lost when switching presets
    await _saveCurrentToActivePreset();

    // Apply generation settings to LLM config
    final llmNotifier = _ref.read(llmConfigProvider.notifier);
    final gen = preset.generationSettings;

    llmNotifier.updateTemperature(gen.temperature);
    llmNotifier.updateTopP(gen.topP);
    llmNotifier.updateTopK(gen.topK);
    llmNotifier.updateMinP(gen.minP);
    llmNotifier.updateTypicalP(gen.typicalP);
    llmNotifier.updateRepetitionPenalty(gen.repetitionPenalty);
    llmNotifier.updateRepetitionPenaltyRange(gen.repetitionPenaltyRange);
    llmNotifier.updateFrequencyPenalty(gen.frequencyPenalty);
    llmNotifier.updatePresencePenalty(gen.presencePenalty);
    llmNotifier.updateTailFreeSampling(gen.tailFreeSampling);
    llmNotifier.updateTopA(gen.topA);
    llmNotifier.updateMirostatMode(gen.mirostatMode);
    llmNotifier.updateMirostatTau(gen.mirostatTau);
    llmNotifier.updateMirostatEta(gen.mirostatEta);
    llmNotifier.updateMaxTokens(gen.maxTokens);
    llmNotifier.updateStopSequences(gen.stopSequences);
    llmNotifier.updateSeed(gen.seed);
    llmNotifier.updateStreamEnabled(gen.streamEnabled);

    // Wait until generation-settings writes are durable before restoring
    // provider connection data.
    await llmNotifier.flushPersistence();

    // Restore provider model configs (and confirmed HTTPS endpoints only;
    // API keys are never overwritten from presets and never carried over across
    // changed endpoints).
    final sanitizedSettings =
        AIPreset.sanitizeProviderSettings(preset.providerSettings);
    if (sanitizedSettings != null && sanitizedSettings.isNotEmpty) {
      await llmNotifier.restoreProviderConfigs(
        sanitizedSettings,
        allowApiUrlOverride: allowApiUrlOverride,
        approvedApiUrlProviders: approvedApiUrlProviders,
      );
    }

    // Switch provider and force-refresh connection settings only for recognized
    // providers; never fall back to OpenAI on unknown provider strings (S28).
    final targetProvider = resolvePresetProvider(preset.provider);
    if (targetProvider != null) {
      final currentProvider = _ref.read(llmConfigProvider).provider;
      if (targetProvider == currentProvider || allowProviderSwitch) {
        await llmNotifier.forceSetProvider(targetProvider);
      }
    }

    // Apply prompt manager config (reset to default if not present)
    final promptNotifier = _ref.read(promptManagerProvider.notifier);
    if (preset.promptManagerConfig != null) {
      await promptNotifier.applyPreset(PromptManagerPreset(
        id: preset.id,
        name: preset.name,
        config: preset.promptManagerConfig!,
        createdAt: preset.createdAt,
        updatedAt: preset.updatedAt,
      ));
    } else {
      // Reset to default prompt manager config when preset doesn't have one
      await promptNotifier.resetToDefault();
    }

    // Apply instruct template if present
    if (preset.instructTemplateId != null) {
      _ref.read(activeInstructTemplateIdProvider.notifier).state =
          preset.instructTemplateId!;
    }

    // Set as active preset
    await _ref
        .read(activeAIPresetIdProvider.notifier)
        .setActivePreset(preset.id);
  }

  /// Create a preset from current settings
  Future<AIPreset> createFromCurrentSettings({
    required String name,
    String? description,
  }) async {
    final llmConfig = _ref.read(llmConfigProvider);
    final llmNotifier = _ref.read(llmConfigProvider.notifier);
    final promptConfig = _ref.read(promptManagerProvider);
    final instructTemplateId = _ref.read(activeInstructTemplateIdProvider);

    // Capture configurations for ALL providers WITHOUT API keys (R5).
    final allProviderConfigs = AIPreset.sanitizeProviderSettings(
      await llmNotifier.getAllProviderConfigs(includeSecrets: false),
    );

    return AIPreset(
      id: const Uuid().v4(),
      name: name,
      description: description,
      isBuiltIn: false,
      createdAt: DateTime.now(),
      updatedAt: DateTime.now(),
      generationSettings: GenerationPreset(
        temperature: llmConfig.temperature,
        topP: llmConfig.topP,
        topK: llmConfig.topK,
        minP: llmConfig.minP,
        typicalP: llmConfig.typicalP,
        repetitionPenalty: llmConfig.repetitionPenalty,
        repetitionPenaltyRange: llmConfig.repetitionPenaltyRange,
        frequencyPenalty: llmConfig.frequencyPenalty,
        presencePenalty: llmConfig.presencePenalty,
        tailFreeSampling: llmConfig.tailFreeSampling,
        topA: llmConfig.topA,
        mirostatMode: llmConfig.mirostatMode,
        mirostatTau: llmConfig.mirostatTau,
        mirostatEta: llmConfig.mirostatEta,
        maxTokens: llmConfig.maxTokens,
        stopSequences: llmConfig.stopSequences,
        seed: llmConfig.seed,
        streamEnabled: llmConfig.streamEnabled,
      ),
      promptManagerConfig: promptConfig,
      instructTemplateId: instructTemplateId,
      provider: llmConfig.provider.name,
      providerSettings: allProviderConfigs,
    );
  }

  /// Export current settings as JSON
  Future<Map<String, dynamic>> exportCurrentSettings(String name) async {
    final preset = await createFromCurrentSettings(name: name);
    return preset.toExportJson();
  }
}

/// Provider for AI Preset Manager
final aiPresetManagerProvider = Provider<AIPresetManager>((ref) {
  return AIPresetManager(ref);
});
