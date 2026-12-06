import 'dart:async';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/core/security/vault_secret_settings_store.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/services/stt_service.dart';
import 'package:native_tavern/presentation/providers/ai_data_sharing_consent_providers.dart';
import 'package:native_tavern/presentation/providers/external_call_audit_providers.dart';
import 'package:shared_preferences/shared_preferences.dart';

final sttServiceProvider = Provider<STTService>((ref) {
  final service = STTService(
    auditRepository: ref.watch(externalCallAuditRepositoryProvider),
    consentRepository: ref.watch(aiDataSharingConsentRepositoryProvider),
  );
  ref.onDispose(service.dispose);
  return service;
});

final sttSettingsProvider =
    StateNotifierProvider<STTSettingsNotifier, STTSettings>((ref) {
  AppDatabase? db;
  try {
    db = ref.watch(databaseProvider);
  } on UnimplementedError {
    db = null;
  }
  return STTSettingsNotifier(ref.watch(sttServiceProvider), db: db);
});

class STTSettingsNotifier extends StateNotifier<STTSettings> {
  STTSettingsNotifier(
    this._service, {
    AppDatabase? db,
    SharedPreferences? prefs,
  })  : _db = db,
        _prefs = prefs,
        super(const STTSettings()) {
    ready = _loadSettings();
  }

  static const _prefsKey = 'stt_settings';
  static const _secretFields = <String>{'apiKey'};
  final STTService _service;
  final AppDatabase? _db;
  final SharedPreferences? _prefs;
  late final Future<void> ready;
  Future<void> _pendingWrite = Future<void>.value();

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
      if (json == null) return;
      state = STTSettings.fromJson(json);
      _service.updateSettings(state);
    } catch (_) {
      // Corrupt or unavailable preferences fall back to local defaults.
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
      } catch (_) {
        // The active in-memory configuration remains usable.
      }
    });
    return _pendingWrite;
  }

  void setEnabled(bool enabled) {
    state = state.copyWith(enabled: enabled);
    unawaited(_saveSettings());
  }

  void setProvider(STTProvider provider) {
    state = state.copyWith(provider: provider);
    unawaited(_saveSettings());
  }

  void setLanguage(String language) {
    state = state.copyWith(language: language);
    unawaited(_saveSettings());
  }

  void setContinuousListening(bool continuous) {
    state = state.copyWith(continuousListening: continuous);
    unawaited(_saveSettings());
  }

  void setAutoSend(bool autoSend) {
    state = state.copyWith(autoSend: autoSend);
    unawaited(_saveSettings());
  }

  void setShowPartialResults(bool show) {
    state = state.copyWith(showPartialResults: show);
    unawaited(_saveSettings());
  }

  void setApiKey(String? apiKey) {
    state = state.copyWith(apiKey: apiKey?.trim() ?? '');
    unawaited(_saveSettings());
  }

  void setApiEndpoint(String? endpoint) {
    state = state.copyWith(apiEndpoint: endpoint?.trim() ?? '');
    unawaited(_saveSettings());
  }

  void setModel(String? model) {
    state = state.copyWith(model: model?.trim() ?? '');
    unawaited(_saveSettings());
  }

  void reset() {
    state = const STTSettings();
    unawaited(_saveSettings());
  }
}

final sttSessionProvider =
    StateNotifierProvider<STTSessionNotifier, STTSessionState>((ref) {
  return STTSessionNotifier(ref.watch(sttServiceProvider));
});

class STTSessionNotifier extends StateNotifier<STTSessionState> {
  STTSessionNotifier(this._service) : super(_service.state) {
    _subscription = _service.states.listen((next) => state = next);
  }

  final STTService _service;
  late final StreamSubscription<STTSessionState> _subscription;

  Future<void> start() => _service.startListening();
  Future<void> stop() => _service.stopListening();
  Future<void> toggle() => _service.toggleListening();
  Future<void> cancel() => _service.cancelListening();
  Future<bool> openPermissionSettings() => _service.openPermissionSettings();
  void clear() => _service.clearResult();

  @override
  void dispose() {
    unawaited(_subscription.cancel());
    super.dispose();
  }
}

final sttListeningProvider = Provider<bool>(
  (ref) => ref.watch(sttSessionProvider).phase == STTSessionPhase.listening,
);

final sttResultProvider = Provider<STTResult?>(
  (ref) => ref.watch(sttSessionProvider).result,
);

final sttAvailableProvider = FutureProvider<bool>((ref) async {
  ref.watch(sttSettingsProvider);
  return ref.watch(sttServiceProvider).isAvailable();
});

final sttStartListeningProvider = Provider<Future<void> Function()>((ref) {
  return ref.read(sttSessionProvider.notifier).start;
});

final sttStopListeningProvider = Provider<Future<void> Function()>((ref) {
  return ref.read(sttSessionProvider.notifier).stop;
});

final sttToggleListeningProvider = Provider<Future<void> Function()>((ref) {
  return ref.read(sttSessionProvider.notifier).toggle;
});

final sttCancelListeningProvider = Provider<Future<void> Function()>((ref) {
  return ref.read(sttSessionProvider.notifier).cancel;
});

final sttClearResultProvider = Provider<void Function()>((ref) {
  return ref.read(sttSessionProvider.notifier).clear;
});
