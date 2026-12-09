import 'dart:async';
import 'dart:convert';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/core/security/vault_secret_settings_store.dart';
import 'package:native_tavern/core/security/e2ee_egress_guard.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/tts_service.dart';
import 'package:native_tavern/presentation/providers/ai_data_sharing_consent_providers.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:native_tavern/presentation/providers/external_call_audit_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';

/// Provider for TTS service
final ttsServiceProvider = Provider<TTSService>((ref) {
  final service = TTSService(
    auditRepository: ref.watch(externalCallAuditRepositoryProvider),
    consentRepository: ref.watch(aiDataSharingConsentRepositoryProvider),
  );
  ref.onDispose(() => service.dispose());
  return service;
});

/// Provider for TTS settings
final ttsSettingsProvider =
    StateNotifierProvider<TTSSettingsNotifier, TTSSettings>((ref) {
  AppDatabase? db;
  try {
    db = ref.watch(databaseProvider);
  } on UnimplementedError {
    db = null;
  }
  return TTSSettingsNotifier(ref.watch(ttsServiceProvider), db: db);
});

/// Notifier for TTS settings (stores API keys in encrypted vault DB, R10)
class TTSSettingsNotifier extends StateNotifier<TTSSettings> {
  static const _prefsKey = 'tts_settings';
  static const _secretFields = <String>{'apiKey'};
  final TTSService _service;
  final AppDatabase? _db;
  final SharedPreferences? _prefs;
  late final Future<void> ready;
  Future<void> _pendingWrite = Future<void>.value();

  TTSSettingsNotifier(
    this._service, {
    AppDatabase? db,
    SharedPreferences? prefs,
  })  : _db = db,
        _prefs = prefs,
        super(const TTSSettings()) {
    ready = _loadSettings();
  }

  Future<void> flushPersistence() async {
    await ready;
    await _pendingWrite;
  }

  Future<void> _loadSettings() async {
    try {
      final json = await VaultSecretSettingsStore.loadAndMigrate(
        storageKey: _prefsKey,
        secretFields: _secretFields,
        db: _db,
        prefs: _prefs,
      );
      if (json != null) {
        state = TTSSettings.fromJson(json);
        _service.updateSettings(state);
      }
    } catch (e) {
      // Use default settings on error
    }
  }

  Future<void> _saveSettings() {
    _service.updateSettings(state);
    final snapshot = state.toJson();
    _pendingWrite = _pendingWrite.then((_) async {
      try {
        await VaultSecretSettingsStore.save(
          storageKey: _prefsKey,
          json: snapshot,
          secretFields: _secretFields,
          db: _db,
          prefs: _prefs,
        );
      } catch (e) {
        // Ignore save errors
      }
    });
    return _pendingWrite;
  }

  void setEnabled(bool enabled) {
    state = state.copyWith(enabled: enabled);
    _saveSettings();
  }

  void setProvider(TTSProvider provider) {
    state = state.copyWith(provider: provider);
    _saveSettings();
  }

  void setVoiceId(String? voiceId) {
    state = state.copyWith(voiceId: voiceId);
    _saveSettings();
  }

  void setRate(double rate) {
    state = state.copyWith(rate: rate.clamp(0.5, 2.0));
    _saveSettings();
  }

  void setPitch(double pitch) {
    state = state.copyWith(pitch: pitch.clamp(0.5, 2.0));
    _saveSettings();
  }

  void setVolume(double volume) {
    state = state.copyWith(volume: volume.clamp(0.0, 1.0));
    _saveSettings();
  }

  void setAutoPlay(bool autoPlay) {
    state = state.copyWith(autoPlay: autoPlay);
    _saveSettings();
  }

  void setQueueMessages(bool queue) {
    state = state.copyWith(queueMessages: queue);
    _saveSettings();
  }

  void setApiKey(String? apiKey) {
    state = state.copyWith(apiKey: apiKey);
    _saveSettings();
  }

  void setApiEndpoint(String? endpoint) {
    state = state.copyWith(apiEndpoint: endpoint);
    _saveSettings();
  }

  void reset() {
    state = const TTSSettings();
    _saveSettings();
  }
}

/// Provider for character voice settings
final characterVoiceSettingsProvider = StateNotifierProvider.family<
    CharacterVoiceSettingsNotifier,
    CharacterVoiceSettings?,
    String>((ref, characterId) {
  final service = ref.watch(ttsServiceProvider);
  AppDatabase? db;
  try {
    db = ref.watch(databaseProvider);
  } on UnimplementedError {
    db = null;
  }
  return CharacterVoiceSettingsNotifier(service, characterId, db: db);
});

/// Notifier for character voice settings (stored in SQLCipher vault, UC2-3)
class CharacterVoiceSettingsNotifier
    extends StateNotifier<CharacterVoiceSettings?> {
  final TTSService _service;
  final String characterId;
  final AppDatabase? _db;
  late final Future<void> initialized;

  CharacterVoiceSettingsNotifier(
    this._service,
    this.characterId, {
    AppDatabase? db,
  })  : _db = db,
        super(null) {
    initialized = _loadSettings();
  }

  Future<void> _loadSettings() async {
    try {
      final jsonStr = await VaultSecretSettingsStore.readVaultString(
        storageKey: 'character_voice_$characterId',
        db: _db,
      );
      if (!mounted) return;
      if (jsonStr != null) {
        final json = jsonDecode(jsonStr) as Map<String, dynamic>;
        state = CharacterVoiceSettings.fromJson(json);
        if (state != null) {
          _service.setCharacterVoice(state!);
        }
      }
    } catch (e) {
      // Use default settings on error
    }
  }

  Future<void> _saveSettings() async {
    if (state == null) return;
    try {
      final jsonStr = jsonEncode(state!.toJson());
      await VaultSecretSettingsStore.writeVaultString(
        storageKey: 'character_voice_$characterId',
        value: jsonStr,
        db: _db,
      );
      _service.setCharacterVoice(state!);
    } catch (e) {
      // Ignore save errors
    }
  }

  void setVoiceId(String? voiceId) {
    state = CharacterVoiceSettings(
      characterId: characterId,
      voiceId: voiceId,
      rate: state?.rate,
      pitch: state?.pitch,
      volume: state?.volume,
    );
    _saveSettings();
  }

  void setRate(double? rate) {
    state = CharacterVoiceSettings(
      characterId: characterId,
      voiceId: state?.voiceId,
      rate: rate?.clamp(0.5, 2.0),
      pitch: state?.pitch,
      volume: state?.volume,
    );
    _saveSettings();
  }

  void setPitch(double? pitch) {
    state = CharacterVoiceSettings(
      characterId: characterId,
      voiceId: state?.voiceId,
      rate: state?.rate,
      pitch: pitch?.clamp(0.5, 2.0),
      volume: state?.volume,
    );
    _saveSettings();
  }

  void setVolume(double? volume) {
    state = CharacterVoiceSettings(
      characterId: characterId,
      voiceId: state?.voiceId,
      rate: state?.rate,
      pitch: state?.pitch,
      volume: volume?.clamp(0.0, 1.0),
    );
    _saveSettings();
  }

  void clear() {
    state = null;
    SharedPreferences.getInstance().then((prefs) {
      prefs.remove('character_voice_$characterId');
    });
  }
}

final ttsPlaybackStateProvider =
    StateNotifierProvider<TTSPlaybackNotifier, TTSPlaybackState>((ref) {
  return TTSPlaybackNotifier(ref.watch(ttsServiceProvider));
});

class TTSPlaybackNotifier extends StateNotifier<TTSPlaybackState> {
  TTSPlaybackNotifier(TTSService service) : super(service.playbackState) {
    _subscription = service.playbackStates.listen((next) => state = next);
  }

  late final StreamSubscription<TTSPlaybackState> _subscription;

  @override
  void dispose() {
    unawaited(_subscription.cancel());
    super.dispose();
  }
}

final ttsSpeakingProvider = Provider<bool>((ref) {
  return ref.watch(
    ttsPlaybackStateProvider.select((state) => state.isPlaying),
  );
});

/// Provider for available voices
final availableVoicesProvider = FutureProvider<List<TTSVoice>>((ref) async {
  final service = ref.watch(ttsServiceProvider);
  await service.initialize();
  return service.availableVoices;
});

/// Most recent notice recorded when automatic remote TTS playback was skipped
/// because Venice E2EE is active (UC1-2).
final ttsAutoPlayVeniceEgressNoticeProvider =
    StateProvider<String?>((ref) => null);

/// Returns `true` when [settings] sends speech synthesis text to a non-local
/// remote server (everything except on-device system TTS and loopback servers).
bool isRemoteTtsSettings(TTSSettings settings) {
  if (settings.provider == TTSProvider.system) return false;
  if (settings.provider == TTSProvider.openaiCompatible &&
      isLoopbackEndpointUrl(settings.apiEndpoint)) {
    return false;
  }
  return true;
}

typedef TTSSpeakAction = Future<void> Function(
  String text, {
  String? characterId,
  String? ownerId,
  String? sourceId,
  bool allowVenicePlaintextEgress,
});

/// TTS action provider for speaking text.
final ttsSpeakProvider = Provider<TTSSpeakAction>((ref) {
  final service = ref.watch(ttsServiceProvider);
  final settings = ref.watch(ttsSettingsProvider);

  return (
    String text, {
    String? characterId,
    String? ownerId,
    String? sourceId,
    bool allowVenicePlaintextEgress = false,
  }) async {
    if (!settings.enabled) return;

    if (isRemoteTtsSettings(settings)) {
      final llmConfig = ref.read(llmConfigProvider);
      if (shouldBlockAutomaticPlaintextEgress(
        llmConfig: llmConfig,
        userExplicitlyAllowedEgress: allowVenicePlaintextEgress,
      )) {
        ref.read(ttsAutoPlayVeniceEgressNoticeProvider.notifier).state =
            'Remote TTS (${settings.provider.displayName}) was skipped because '
            '${llmConfig.provider.e2eeProviderLabel} E2EE is active and would send decrypted chat text in '
            'plaintext outside the ${llmConfig.provider.e2eeProviderLabel} TEE.';
        return;
      }
    }

    if (characterId != null) {
      await ref
          .read(characterVoiceSettingsProvider(characterId).notifier)
          .initialized;
    }
    await service.initialize();
    await service.speak(
      text,
      characterId: characterId,
      ownerId: ownerId,
      sourceId: sourceId,
    );
  };
});

typedef TTSStopAction = Future<void> Function({String? ownerId});

/// TTS stop provider.
final ttsStopProvider = Provider<TTSStopAction>((ref) {
  final service = ref.watch(ttsServiceProvider);

  return ({String? ownerId}) => service.stop(ownerId: ownerId);
});

final ttsPauseProvider = Provider<Future<void> Function()>((ref) {
  final service = ref.watch(ttsServiceProvider);
  return service.pause;
});

final ttsResumeProvider = Provider<Future<void> Function()>((ref) {
  final service = ref.watch(ttsServiceProvider);
  return service.resume;
});
