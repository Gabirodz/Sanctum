import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cached_network_image/cached_network_image.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_inappwebview/flutter_inappwebview.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:native_tavern/app.dart';
import 'package:native_tavern/core/security/android_security_channel.dart';
import 'package:native_tavern/core/security/endpoint_security_policy.dart';
import 'package:native_tavern/core/security/safe_network_image_provider.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/data/repositories/character_repository.dart';
import 'package:native_tavern/data/repositories/chat_repository.dart';
import 'package:native_tavern/data/repositories/world_info_repository.dart';
import 'package:native_tavern/domain/repositories/mcp_repository.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:native_tavern/domain/services/debug_log_service.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/google_drive_service.dart';
import 'package:native_tavern/domain/services/import_service.dart';
import 'package:native_tavern/domain/services/chutes/chutes_tee_service.dart' show chutesTofuStorageKey;
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/domain/services/variables_service.dart';
import 'package:native_tavern/domain/services/venice/venice_intel_crl_service.dart';
import 'package:native_tavern/domain/services/venice/venice_tofu_pin_store.dart';
import 'package:native_tavern/presentation/providers/ai_data_sharing_consent_providers.dart';
import 'package:native_tavern/presentation/providers/external_call_audit_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/screens/import/import_screen.dart';
import 'package:native_tavern/presentation/screens/security/vault_lock_screen.dart';
import 'package:path_provider/path_provider.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Root widget that enforces mandatory passphrase unlock of the local
/// SQLCipher-encrypted database before mounting [NativeTavernApp].
///
/// Locking tears down the keyed [ProviderScope], closes [AppDatabase], and
/// clears [InitializationService] so decrypted chat state is evicted from
/// memory.
class VaultGateApp extends StatefulWidget {
  final VaultService vaultService;
  final SharedPreferences prefs;
  final AndroidSecurityChannel securityChannel;

  /// Optional builder used in tests to replace [NativeTavernApp] once unlocked.
  final WidgetBuilder? unlockedAppBuilder;

  /// Optional monotonic elapsed time source for deterministic auto-lock
  /// testing without depending on wall-clock [DateTime.now].
  final Duration Function()? monotonicElapsedProvider;

  /// Optional UTC wall-clock source for deterministic sleep-aware auto-lock
  /// testing (R19).
  final DateTime Function()? wallClockProvider;

  /// Deliberate countdown duration forwarded to [VaultLockScreen]'s wipe
  /// confirmation dialog (defaults to 10 seconds; injectable for tests).
  final Duration wipeCountdownDuration;

  /// Interval for proactively refreshing the Android `elapsedRealtime`
  /// baseline while the vault is unlocked (S20).
  final Duration realtimeRefreshInterval;

  /// Optional directory providers for full-wipe cleanup (primarily for tests;
  /// default to `path_provider` directories on real platforms, S19).
  final Future<Directory?> Function()? supportDirProvider;
  final Future<Directory?> Function()? tempDirProvider;
  final Future<Directory?> Function()? cacheDirProvider;
  final Future<Directory?> Function()? documentsDirProvider;

  /// Optional extra external secret/cache cleanup callback invoked during wipe
  /// alongside the built-in MCP credential, image cache, and WebView cleanup
  /// (S19).
  final Future<void> Function()? onClearExternalSecretsAndCaches;

  const VaultGateApp({
    super.key,
    required this.vaultService,
    required this.prefs,
    this.securityChannel = AndroidSecurityChannel.instance,
    this.unlockedAppBuilder,
    this.monotonicElapsedProvider,
    this.wallClockProvider,
    this.wipeCountdownDuration = const Duration(seconds: 10),
    this.realtimeRefreshInterval = const Duration(seconds: 30),
    this.supportDirProvider,
    this.tempDirProvider,
    this.cacheDirProvider,
    this.documentsDirProvider,
    this.onClearExternalSecretsAndCaches,
  });

  @override
  State<VaultGateApp> createState() => _VaultGateAppState();
}

class _VaultGateAppState extends State<VaultGateApp>
    with WidgetsBindingObserver {
  late VaultStatus _status;
  late VaultAutoLockTimeout _autoLockTimeout;
  late bool _flagSecureEnabled;
  bool _retryingLegacyMigration = false;

  int _sessionEpoch = 0;
  final Stopwatch _sessionMonotonicStopwatch = Stopwatch();
  final Stopwatch _backgroundStopwatch = Stopwatch();
  Timer? _backgroundAutoLockTimer;
  Timer? _realtimeRefreshTimer;
  Duration? _backgroundStartElapsed;
  DateTime? _backgroundStartWallClock;
  int? _backgroundStartRealtimeMs;
  int? _lastKnownRealtimeMs;
  Duration? _lastKnownRealtimeMonotonicAt;
  Duration? _lastInteractionRefreshMonotonicAt;
  int _realtimeFetchToken = 0;
  int _backgroundToken = 0;
  bool _isBackgrounded = false;

  AppDatabase? _database;
  String? _cipherVersion;
  CharacterRepository? _characterRepo;
  ChatRepository? _chatRepo;
  WorldInfoRepository? _worldInfoRepo;
  FileExternalCallAuditRepository? _externalCallAudit;
  SharedPreferencesAiDataSharingConsentRepository? _aiDataSharingConsent;
  LLMService? _llmService;
  ImportService? _importService;

  DateTime _nowUtc() => (widget.wallClockProvider?.call() ?? DateTime.now()).toUtc();

  Duration _currentMonotonic() {
    if (widget.monotonicElapsedProvider != null) {
      return widget.monotonicElapsedProvider!();
    }
    if (!_sessionMonotonicStopwatch.isRunning) {
      _sessionMonotonicStopwatch.start();
    }
    return _sessionMonotonicStopwatch.elapsed;
  }

  int? _estimateSynchronousRealtimeBaselineMs() {
    final lastMs = _lastKnownRealtimeMs;
    final capturedAt = _lastKnownRealtimeMonotonicAt;
    if (lastMs == null || capturedAt == null) {
      return null;
    }
    final delta = _currentMonotonic() - capturedAt;
    final deltaMs = delta.isNegative ? 0 : delta.inMilliseconds;
    return lastMs + deltaMs;
  }

  void _captureElapsedRealtimeBaseline() {
    final fetchToken = ++_realtimeFetchToken;
    final captureMonotonic = _currentMonotonic();
    unawaited(
      widget.securityChannel.getElapsedRealtimeMs().then((realtimeMs) {
        if (!mounted || _realtimeFetchToken != fetchToken) {
          return;
        }
        if (realtimeMs != null && realtimeMs >= 0) {
          _lastKnownRealtimeMs = realtimeMs;
          _lastKnownRealtimeMonotonicAt = captureMonotonic;
        } else {
          _lastKnownRealtimeMs = null;
          _lastKnownRealtimeMonotonicAt = null;
        }
      }),
    );
  }

  void _startRealtimeRefreshTimer() {
    _stopRealtimeRefreshTimer();
    if (_status != VaultStatus.unlocked || _isBackgrounded) {
      return;
    }
    if (widget.realtimeRefreshInterval <= Duration.zero) {
      return;
    }
    _realtimeRefreshTimer = Timer.periodic(
      widget.realtimeRefreshInterval,
      (_) {
        if (!mounted || _status != VaultStatus.unlocked || _isBackgrounded) {
          _stopRealtimeRefreshTimer();
          return;
        }
        _captureElapsedRealtimeBaseline();
      },
    );
  }

  void _stopRealtimeRefreshTimer() {
    _realtimeRefreshTimer?.cancel();
    _realtimeRefreshTimer = null;
  }

  void _onUserPointerInteraction() {
    if (_status != VaultStatus.unlocked || _isBackgrounded) {
      return;
    }
    final nowMono = _currentMonotonic();
    final lastInteraction = _lastInteractionRefreshMonotonicAt;
    if (_lastKnownRealtimeMs == null ||
        lastInteraction == null ||
        (nowMono - lastInteraction) >= const Duration(seconds: 10)) {
      _lastInteractionRefreshMonotonicAt = nowMono;
      _captureElapsedRealtimeBaseline();
    }
  }

  void _startBackgroundTimer(Duration timeout) {
    if (_isBackgrounded) return;
    _isBackgrounded = true;
    _stopRealtimeRefreshTimer();
    final token = ++_backgroundToken;
    _backgroundStartWallClock = _nowUtc();
    // S20: Synchronously seed the deep-sleep baseline from our proactively
    // refreshed elapsedRealtime snapshot so even if Android suspends the
    // isolate before the pause-time platform call returns, auto-lock still has
    // a valid baseline on resume.
    _backgroundStartRealtimeMs = _estimateSynchronousRealtimeBaselineMs();

    if (widget.monotonicElapsedProvider != null) {
      _backgroundStartElapsed = widget.monotonicElapsedProvider!();
    } else {
      _backgroundStopwatch
        ..reset()
        ..start();
    }

    // S20: Actively lock in the background once the timeout expires so the
    // SQLCipher handle and key are released promptly before the user resumes.
    _backgroundAutoLockTimer?.cancel();
    _backgroundAutoLockTimer = Timer(timeout, () {
      if (!mounted ||
          _status != VaultStatus.unlocked ||
          !_isBackgrounded ||
          _backgroundToken != token) {
        return;
      }
      unawaited(_lockVault());
    });

    // R19 / S20: Also request a fresh Android SystemClock.elapsedRealtime()
    // reading on pause to refine the baseline whenever the platform answers.
    final pauseMonotonic = _currentMonotonic();
    unawaited(
      widget.securityChannel.getElapsedRealtimeMs().then((realtimeMs) {
        if (mounted && _isBackgrounded && _backgroundToken == token) {
          if (realtimeMs != null && realtimeMs >= 0) {
            _backgroundStartRealtimeMs = realtimeMs;
            _lastKnownRealtimeMs = realtimeMs;
            _lastKnownRealtimeMonotonicAt = pauseMonotonic;
          }
        }
      }),
    );
  }

  ({Duration? syncElapsed, int? startRealtimeMs}) _stopAndReadBackgroundClocks() {
    _backgroundAutoLockTimer?.cancel();
    _backgroundAutoLockTimer = null;
    if (!_isBackgrounded) {
      return (syncElapsed: null, startRealtimeMs: null);
    }
    _isBackgrounded = false;
    _backgroundToken++;
    final startRealtimeMs = _backgroundStartRealtimeMs;
    _backgroundStartRealtimeMs = null;

    Duration? monotonicDelta;
    if (widget.monotonicElapsedProvider != null) {
      final start = _backgroundStartElapsed;
      _backgroundStartElapsed = null;
      if (start != null) {
        final delta = widget.monotonicElapsedProvider!() - start;
        monotonicDelta = delta.isNegative ? Duration.zero : delta;
      }
    } else {
      _backgroundStopwatch.stop();
      monotonicDelta = _backgroundStopwatch.elapsed;
      _backgroundStopwatch.reset();
    }

    Duration? wallDelta;
    final startWall = _backgroundStartWallClock;
    _backgroundStartWallClock = null;
    if (startWall != null) {
      final delta = _nowUtc().difference(startWall);
      wallDelta = delta.isNegative ? Duration.zero : delta;
    }

    // Take the maximum of monotonic and wall-clock deltas so sleep time
    // counts even on platforms without SystemClock.elapsedRealtime, while a
    // backward wall-clock jump cannot erase monotonic elapsed time (R19).
    Duration? syncMax = monotonicDelta;
    if (wallDelta != null && (syncMax == null || wallDelta > syncMax)) {
      syncMax = wallDelta;
    }
    return (syncElapsed: syncMax, startRealtimeMs: startRealtimeMs);
  }

  void _resetBackgroundTimer() {
    _isBackgrounded = false;
    _backgroundToken++;
    _backgroundAutoLockTimer?.cancel();
    _backgroundAutoLockTimer = null;
    _backgroundStartElapsed = null;
    _backgroundStartWallClock = null;
    _backgroundStartRealtimeMs = null;
    _backgroundStopwatch
      ..stop()
      ..reset();
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);

    // S9: Clean up any leftover `.partial` migration files from a crash
    // mid-migration without touching an intact legacy database.sqlite.
    if (widget.vaultService.hasPartialVaultArtifacts()) {
      unawaited(widget.vaultService.cleanupPartialVaultArtifacts());
    }

    // S5: Hydrate persisted LAN http:// allowlist opt-ins at startup.
    unawaited(LanHttpAllowlistStore.instance.attachPreferences(widget.prefs));

    if (widget.vaultService.hasExistingVault()) {
      _status = VaultStatus.locked;
    } else if (widget.vaultService.hasOrphanedVaultFile()) {
      _status = VaultStatus.orphaned;
    } else {
      _status = VaultStatus.needsSetup;
    }
    _autoLockTimeout = VaultAutoLockTimeout.fromStorageValue(
      widget.prefs.getString(VaultAutoLockTimeout.prefsKey),
      fallback: VaultAutoLockTimeout.oneMinute,
    );
    _flagSecureEnabled =
        widget.prefs.getBool(VaultService.flagSecurePrefsKey) ?? true;

    // Always force FLAG_SECURE on while locked/setup/orphaned, regardless of
    // the user's unlocked preference.
    unawaited(widget.securityChannel.setFlagSecure(true));
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _resetBackgroundTimer();
    _stopRealtimeRefreshTimer();
    _sessionMonotonicStopwatch.stop();
    final db = _database;
    _database = null;
    if (db != null) {
      unawaited(db.close());
    }
    InitializationService.reset();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (_status != VaultStatus.unlocked) {
      _resetBackgroundTimer();
      _stopRealtimeRefreshTimer();
      return;
    }

    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      final timeout = _autoLockTimeout.duration;
      if (_autoLockTimeout == VaultAutoLockTimeout.immediate) {
        _stopRealtimeRefreshTimer();
        unawaited(_lockVault());
      } else if (timeout != null) {
        _startBackgroundTimer(timeout);
      } else {
        _stopRealtimeRefreshTimer();
      }
      return;
    }

    if (state == AppLifecycleState.resumed) {
      final clocks = _stopAndReadBackgroundClocks();
      final threshold = _autoLockTimeout.duration;
      if (threshold == null) {
        _captureElapsedRealtimeBaseline();
        _startRealtimeRefreshTimer();
        return;
      }

      final syncElapsed = clocks.syncElapsed;
      if (syncElapsed != null && syncElapsed >= threshold) {
        unawaited(_lockVault());
        return;
      }

      final startRealtimeMs = clocks.startRealtimeMs;
      if (startRealtimeMs != null) {
        final resumeEpoch = _sessionEpoch;
        final resumeMonotonic = _currentMonotonic();
        unawaited(
          widget.securityChannel.getElapsedRealtimeMs().then((endRealtimeMs) {
            if (!mounted ||
                _status != VaultStatus.unlocked ||
                _sessionEpoch != resumeEpoch) {
              return;
            }
            if (endRealtimeMs == null) {
              _lastKnownRealtimeMs = null;
              _lastKnownRealtimeMonotonicAt = null;
              if (!_isBackgrounded) {
                _startRealtimeRefreshTimer();
              }
              return;
            }
            final realtimeDeltaMs = endRealtimeMs - startRealtimeMs;
            if (realtimeDeltaMs >= threshold.inMilliseconds) {
              unawaited(_lockVault());
              return;
            }
            _lastKnownRealtimeMs = endRealtimeMs;
            _lastKnownRealtimeMonotonicAt = resumeMonotonic;
            if (!_isBackgrounded) {
              _startRealtimeRefreshTimer();
            }
          }),
        );
      } else {
        _captureElapsedRealtimeBaseline();
        _startRealtimeRefreshTimer();
      }
    }
  }

  Future<void> _handleCreateVault(String passphrase) async {
    final database = await widget.vaultService.createVault(
      passphrase,
      migrateLegacyPlaintext: true,
      deleteLegacyPlaintext: true,
      prefs: widget.prefs,
    );
    await _activateUnlockedSession(database);
  }

  Future<void> _handleRetryLegacyMigration(String passphrase) async {
    final database = await widget.vaultService.retryLegacyMigration(
      passphrase,
      deleteLegacyPlaintext: true,
      prefs: widget.prefs,
    );
    await _activateUnlockedSession(database);
  }

  void _handleStartRetryLegacyMigration() {
    if (!mounted || !widget.vaultService.canRetryLegacyMigration()) return;
    setState(() {
      _retryingLegacyMigration = true;
    });
  }

  void _handleCancelRetryLegacyMigration() {
    if (!mounted) return;
    setState(() {
      _retryingLegacyMigration = false;
    });
  }

  Future<void> _handleUnlockVault(String passphrase) async {
    final database = await widget.vaultService.unlockVault(passphrase);
    await _activateUnlockedSession(database);
  }

  Future<void> _activateUnlockedSession(AppDatabase database) async {
    try {
      final initData = await InitializationService.initializeWithDatabase(
        database,
        widget.vaultService.dataPath,
      );
      final cipherVersion = await database.readCipherVersion();

      // H8 / R18 / UC2-3: Activate the vault-wrapped media & audit-log
      // encryption key, bind VariablesService to SQLCipher, and migrate any
      // legacy plaintext image media, audit logs, or vector collections.
      await VaultMediaCipher.instance.initializeFromDatabase(database);
      VariablesService.instance.attachDatabase(database);
      unawaited(VariablesService.instance.initialize());
      final mediaDirs = <Directory>[
        Directory('${initData.dataPath}${Platform.pathSeparator}avatars'),
        Directory('${initData.dataPath}${Platform.pathSeparator}backgrounds'),
        Directory('${initData.dataPath}${Platform.pathSeparator}sprites'),
        Directory('${initData.dataPath}${Platform.pathSeparator}moments'),
        Directory('${initData.dataPath}${Platform.pathSeparator}worlds'),
        Directory('${initData.dataPath}${Platform.pathSeparator}attachments'),
        Directory(
          '${Directory(initData.dataPath).parent.path}${Platform.pathSeparator}chat_images',
        ),
      ];
      unawaited(
        VaultMediaCipher.instance.migratePlaintextMediaDirectories(mediaDirs),
      );
      unawaited(
        VaultMediaCipher.instance.migratePlaintextAuditLog(
          File(
            '${initData.dataPath}${Platform.pathSeparator}audit'
            '${Platform.pathSeparator}external_calls.jsonl',
          ),
        ),
      );
      unawaited(
        VaultMediaCipher.instance.migratePlaintextAuditLog(
          File(
            '${initData.dataPath}${Platform.pathSeparator}audit'
            '${Platform.pathSeparator}mcp_activity.jsonl',
          ),
        ),
      );
      unawaited(
        VaultMediaCipher.instance.migratePlaintextAuditLog(
          File(
            '${initData.dataPath}${Platform.pathSeparator}audit'
            '${Platform.pathSeparator}tool_executions.jsonl',
          ),
        ),
      );
      unawaited(
        _migratePlaintextJsonFile(
          File(
            '${initData.dataPath}${Platform.pathSeparator}vector_collections.json',
          ),
        ),
      );

      final characterRepo = CharacterRepository(database, initData.dataPath);
      final chatRepo = ChatRepository(database);
      final worldInfoRepo = WorldInfoRepository(database);
      final externalCallAudit = FileExternalCallAuditRepository(
        dataPath: initData.dataPath,
      );
      final aiDataSharingConsent =
          SharedPreferencesAiDataSharingConsentRepository(widget.prefs);
      final llmService = LLMService(
        auditRepository: externalCallAudit,
        consentRepository: aiDataSharingConsent,
        // S6: persist Venice TOFU enclave pins & Intel CRL cache in the vault
        // so remembered fingerprints and verified CRLs survive restarts.
        veniceTofuPinStore: DatabaseVeniceTofuPinStore(database),
        veniceIntelCrlStore: DatabaseVeniceIntelCrlStore(database),
        chutesTofuPinStore: DatabaseVeniceTofuPinStore(
          database,
          storageKey: chutesTofuStorageKey,
        ),
      );
      final importService = ImportService(initData.dataPath);

      if (!mounted) {
        await database.close();
        InitializationService.reset();
        return;
      }

      setState(() {
        _database = database;
        _cipherVersion = cipherVersion;
        _characterRepo = characterRepo;
        _chatRepo = chatRepo;
        _worldInfoRepo = worldInfoRepo;
        _externalCallAudit = externalCallAudit;
        SafeNetworkImageProvider.auditSink = externalCallAudit;
        _aiDataSharingConsent = aiDataSharingConsent;
        _llmService = llmService;
        _importService = importService;
        _retryingLegacyMigration = false;
        _resetBackgroundTimer();
        _sessionEpoch++;
        _status = VaultStatus.unlocked;
      });

      // S20: Proactively capture Android elapsedRealtime baseline immediately
      // upon unlock and keep refreshing periodically while unlocked.
      _captureElapsedRealtimeBaseline();
      _startRealtimeRefreshTimer();

      // Apply the user's screenshot-blocking preference only after unlocking.
      unawaited(widget.securityChannel.setFlagSecure(_flagSecureEnabled));
    } catch (_) {
      VaultMediaCipher.instance.clearKey();
      InitializationService.reset();
      try {
        await database.close();
      } catch (_) {}
      rethrow;
    }
  }

  Future<void> _migratePlaintextJsonFile(File file) async {
    try {
      if (!VaultMediaCipher.instance.hasActiveKey || !file.existsSync()) {
        return;
      }
      final raw = await file.readAsBytes();
      if (raw.isEmpty || VaultMediaCipher.isEncryptedBytes(raw)) {
        return;
      }
      await VaultMediaCipher.instance.writeFile(file, raw);
    } catch (_) {
      // Best-effort legacy migration; never block vault unlock.
    }
  }

  Future<void> _lockVault({VaultStatus nextStatus = VaultStatus.locked}) async {
    final db = _database;
    _llmService?.cancelActiveRequest();
    InitializationService.reset();
    _resetBackgroundTimer();
    _stopRealtimeRefreshTimer();
    _realtimeFetchToken++;
    _lastKnownRealtimeMs = null;
    _lastKnownRealtimeMonotonicAt = null;
    _lastInteractionRefreshMonotonicAt = null;

    // Immediately force FLAG_SECURE on whenever returning to any lock screen.
    unawaited(widget.securityChannel.setFlagSecure(true));
    SafeNetworkImageProvider.auditSink = null;
    VaultMediaCipher.instance.clearKey();
    // UC2-4: Evict in-memory debug logs and chat/global variables on lock.
    try {
      DebugLogService().stopCapturing();
      DebugLogService().clearLogs();
    } catch (_) {}
    try {
      VariablesService.instance.clearInMemory();
    } catch (_) {}
    try {
      PaintingBinding.instance.imageCache.clear();
      PaintingBinding.instance.imageCache.clearLiveImages();
    } catch (_) {}

    if (mounted) {
      setState(() {
        _database = null;
        _cipherVersion = null;
        _characterRepo = null;
        _chatRepo = null;
        _worldInfoRepo = null;
        _externalCallAudit = null;
        _aiDataSharingConsent = null;
        _llmService = null;
        _importService = null;
        _retryingLegacyMigration = false;
        _sessionEpoch++;
        _status = nextStatus;
      });
    } else {
      _database = null;
    }

    if (db != null) {
      try {
        await db.close();
      } catch (_) {
        // Best-effort DB close during lock.
      }
    }
  }

  Future<void> _setAutoLockTimeout(VaultAutoLockTimeout timeout) async {
    await widget.prefs.setString(
      VaultAutoLockTimeout.prefsKey,
      timeout.toStorageValue(),
    );
    if (!mounted) return;
    setState(() {
      _autoLockTimeout = timeout;
    });
  }

  Future<void> _setFlagSecureEnabled(bool enabled) async {
    await widget.prefs.setBool(VaultService.flagSecurePrefsKey, enabled);
    // Keep FLAG_SECURE forced on if the vault is not unlocked.
    await widget.securityChannel.setFlagSecure(
      _status == VaultStatus.unlocked ? enabled : true,
    );
    if (!mounted) return;
    setState(() {
      _flagSecureEnabled = enabled;
    });
  }

  Future<void> _changePassphrase({
    required String currentPassphrase,
    required String newPassphrase,
  }) async {
    final db = _database;
    if (db == null) {
      throw StateError('Vault must be unlocked to change passphrase.');
    }
    await widget.vaultService.rekeyVault(
      openDatabase: db,
      currentPassphrase: currentPassphrase,
      newPassphrase: newPassphrase,
    );
  }

  Future<Directory?> _resolveDirectoryBestEffort(
    Future<Directory?> Function()? override,
    Future<Directory> Function() fallback,
  ) async {
    try {
      if (override != null) {
        return await override();
      }
      return await fallback();
    } catch (_) {
      return null;
    }
  }

  Future<void> _clearExternalSecretsAndCaches(
    List<String> knownMcpServerIds, {
    required bool clearNetworkImageDiskCache,
  }) async {
    // 1. Delete MCP bearer tokens from FlutterSecureStorage / McpCredentialRepository.
    const secureStorage = FlutterSecureStorage();
    const mcpCreds = SecureMcpCredentialRepository(storage: secureStorage);
    for (final serverId in knownMcpServerIds) {
      try {
        await mcpCreds.deleteToken(serverId);
      } catch (_) {}
    }
    try {
      final allEntries = await secureStorage.readAll();
      for (final key in allEntries.keys) {
        if (key.startsWith('native_tavern.mcp.')) {
          try {
            await secureStorage.delete(key: key);
          } catch (_) {}
        }
      }
    } catch (_) {}

    // 2. Clear in-memory LAN HTTP allowlist, debug logs, variables, and Google Drive OAuth (UC2-4).
    try {
      await LanHttpAllowlistStore.instance.clear();
    } catch (_) {}
    try {
      DebugLogService().stopCapturing();
      DebugLogService().clearLogs();
    } catch (_) {}
    try {
      VariablesService.instance.clearInMemory();
    } catch (_) {}
    try {
      await GoogleDriveService.instance.signOut();
    } catch (_) {}

    // 3. Evict Flutter's in-memory image cache and CachedNetworkImage disk cache.
    try {
      PaintingBinding.instance.imageCache
        ..clear()
        ..clearLiveImages();
    } catch (_) {}
    if (clearNetworkImageDiskCache) {
      try {
        await CachedNetworkImageProvider.defaultCacheManager.emptyCache();
      } catch (_) {}
    }

    // 4. Clear WebView disk cache, web storage, and cookies on supported platforms.
    if (!kIsWeb && (Platform.isAndroid || Platform.isIOS || Platform.isMacOS)) {
      try {
        await InAppWebViewController.clearAllCache(includeDiskFiles: true);
      } catch (_) {}
      try {
        await WebStorageManager.instance().deleteAllData();
      } catch (_) {}
      try {
        await CookieManager.instance().deleteAllCookies();
      } catch (_) {}
    }

    // 5. Run optional extra test/platform hook.
    if (widget.onClearExternalSecretsAndCaches != null) {
      try {
        await widget.onClearExternalSecretsAndCaches!();
      } catch (_) {}
    }
  }

  List<String> _readKnownMcpServerIdsSync() {
    final ids = <String>[];
    try {
      final settingsFile = File(
        '${widget.vaultService.dataPath}${Platform.pathSeparator}mcp'
        '${Platform.pathSeparator}settings.json',
      );
      if (!settingsFile.existsSync()) {
        return ids;
      }
      final decoded = jsonDecode(settingsFile.readAsStringSync());
      if (decoded is Map<String, dynamic>) {
        final servers = decoded['servers'];
        if (servers is List) {
          for (final entry in servers) {
            if (entry is Map && entry['id'] is String) {
              final id = (entry['id'] as String).trim();
              if (id.isNotEmpty) {
                ids.add(id);
              }
            }
          }
        }
      }
    } catch (_) {}
    return ids;
  }

  Future<void> _wipeVault() async {
    // H7: Require Android device credentials (PIN/pattern/password/biometric)
    // before wiping when a screen lock is configured on the device.
    final authResult =
        await widget.securityChannel.authenticateDeviceCredentials(
      title: 'Confirm Device Credentials',
      reason:
          'Authenticate to permanently wipe all local Sanctum vault data.',
    );
    if (authResult == DeviceCredentialAuthResult.cancelled) {
      throw const VaultWipeCancelledException();
    }

    // Capture known MCP server IDs before deleting dataPath/mcp/settings.json
    // so bearer tokens in FlutterSecureStorage are wiped even if readAll() fails.
    final knownMcpServerIds = _readKnownMcpServerIdsSync();

    if (_status == VaultStatus.unlocked || _database != null) {
      await _lockVault(nextStatus: VaultStatus.locked);
    } else {
      unawaited(widget.securityChannel.setFlagSecure(true));
    }

    // Probe whether native path_provider is available before touching
    // DefaultCacheManager (whose constructor spawns an unawaited
    // getTemporaryDirectory() call that throws uncaught in headless tests).
    var hasNativePathProvider = false;
    Directory? nativeTempDir;
    try {
      nativeTempDir = await getTemporaryDirectory();
      hasNativePathProvider = true;
    } catch (_) {
      hasNativePathProvider = false;
    }

    final documentsDir = await _resolveDirectoryBestEffort(
      widget.documentsDirProvider,
      getApplicationDocumentsDirectory,
    );
    final supportDir = await _resolveDirectoryBestEffort(
      widget.supportDirProvider,
      getApplicationSupportDirectory,
    );
    final tempDir = widget.tempDirProvider != null
        ? await _resolveDirectoryBestEffort(
            widget.tempDirProvider,
            getTemporaryDirectory,
          )
        : nativeTempDir;
    final cacheDir = await _resolveDirectoryBestEffort(
      widget.cacheDirProvider,
      getApplicationCacheDirectory,
    );

    await widget.vaultService.wipeVault(
      prefs: widget.prefs,
      documentsDirectory: documentsDir,
      supportDir: supportDir,
      tempDir: tempDir,
      cacheDir: cacheDir,
      onClearExternalSecretsAndCaches: () => _clearExternalSecretsAndCaches(
        knownMcpServerIds,
        clearNetworkImageDiskCache: hasNativePathProvider,
      ),
    );
    if (mounted) {
      setState(() {
        _retryingLegacyMigration = false;
        _status = VaultStatus.needsSetup;
      });
    }
  }

  VaultController _buildVaultController() {
    return CallbackVaultController(
      initialState: VaultSecurityState(
        cipherVersion: _cipherVersion,
        isEncrypted: true,
        autoLockTimeout: _autoLockTimeout,
        flagSecureEnabled: _flagSecureEnabled,
      ),
      onLockVault: () => _lockVault(nextStatus: VaultStatus.locked),
      onSetAutoLockTimeout: _setAutoLockTimeout,
      onChangePassphrase: _changePassphrase,
      onSetFlagSecureEnabled: _setFlagSecureEnabled,
      onWipeVault: _wipeVault,
      onMatchesVaultPassphrase: widget.vaultService.matchesCurrentPassphrase,
    );
  }

  @override
  Widget build(BuildContext context) {
    if (_status != VaultStatus.unlocked || _database == null) {
      final canRetryLegacy = _status == VaultStatus.orphaned &&
          widget.vaultService.canRetryLegacyMigration();
      final isRetryingLegacy = canRetryLegacy && _retryingLegacyMigration;

      final VaultLockMode lockMode;
      if (isRetryingLegacy) {
        lockMode = VaultLockMode.create;
      } else {
        switch (_status) {
          case VaultStatus.needsSetup:
            lockMode = VaultLockMode.create;
            break;
          case VaultStatus.orphaned:
            lockMode = VaultLockMode.orphanedRecovery;
            break;
          case VaultStatus.locked:
          case VaultStatus.unlocked:
            lockMode = VaultLockMode.unlock;
            break;
        }
      }
      final isCreate = lockMode == VaultLockMode.create;
      final isOrphaned = lockMode == VaultLockMode.orphanedRecovery;
      return MaterialApp(
        title: 'Sanctum',
        debugShowCheckedModeBanner: false,
        themeMode: ThemeMode.dark,
        darkTheme: ThemeData(
          useMaterial3: true,
          brightness: Brightness.dark,
          colorScheme: ColorScheme.fromSeed(
            seedColor: const Color(0xFF6366F1),
            brightness: Brightness.dark,
          ),
        ),
        home: VaultLockScreen(
          key: ValueKey<String>(
            isRetryingLegacy
                ? 'vault-lock-retry-create'
                : 'vault-lock-${lockMode.name}',
          ),
          mode: lockMode,
          hasLegacyUnencryptedDb:
              isCreate && widget.vaultService.hasLegacyPlaintextDatabase(),
          canRetryLegacyMigration: isOrphaned && canRetryLegacy,
          onRetryLegacyMigration: isOrphaned && canRetryLegacy
              ? _handleStartRetryLegacyMigration
              : null,
          onBackToOrphanedRecovery:
              isRetryingLegacy ? _handleCancelRetryLegacyMigration : null,
          getRemainingBackoff: lockMode == VaultLockMode.unlock
              ? widget.vaultService.getRemainingBackoff
              : null,
          wipeCountdownDuration: widget.wipeCountdownDuration,
          onSubmit: isOrphaned
              ? null
              : (isRetryingLegacy
                  ? _handleRetryLegacyMigration
                  : (isCreate ? _handleCreateVault : _handleUnlockVault)),
          onWipeVault: isCreate ? null : _wipeVault,
        ),
      );
    }

    final controller = _buildVaultController();
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => _onUserPointerInteraction(),
      child: ProviderScope(
        key: ValueKey<int>(_sessionEpoch),
        overrides: [
          databaseProvider.overrideWithValue(_database!),
          dataPathProvider.overrideWithValue(widget.vaultService.dataPath),
          characterRepositoryProvider.overrideWithValue(_characterRepo!),
          chatRepositoryProvider.overrideWithValue(_chatRepo!),
          worldInfoRepositoryProvider.overrideWithValue(_worldInfoRepo!),
          llmServiceProvider.overrideWithValue(_llmService!),
          importServiceProvider.overrideWithValue(_importService!),
          externalCallAuditRepositoryProvider
              .overrideWithValue(_externalCallAudit!),
          aiDataSharingConsentRepositoryProvider
              .overrideWithValue(_aiDataSharingConsent!),
          sharedPreferencesProvider.overrideWithValue(widget.prefs),
          vaultControllerProvider.overrideWithValue(controller),
        ],
        child: widget.unlockedAppBuilder != null
            ? Builder(builder: widget.unlockedAppBuilder!)
            : const NativeTavernApp(),
      ),
    );
  }
}
