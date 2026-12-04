import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/app.dart';
import 'package:native_tavern/core/security/android_security_channel.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/core/services/initialization_service.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/data/repositories/character_repository.dart';
import 'package:native_tavern/data/repositories/chat_repository.dart';
import 'package:native_tavern/data/repositories/world_info_repository.dart';
import 'package:native_tavern/domain/services/ai_data_sharing_consent_service.dart';
import 'package:native_tavern/domain/services/external_call_audit_service.dart';
import 'package:native_tavern/domain/services/import_service.dart';
import 'package:native_tavern/domain/services/llm_service.dart';
import 'package:native_tavern/presentation/providers/ai_data_sharing_consent_providers.dart';
import 'package:native_tavern/presentation/providers/external_call_audit_providers.dart';
import 'package:native_tavern/presentation/providers/settings_providers.dart';
import 'package:native_tavern/presentation/screens/import/import_screen.dart';
import 'package:native_tavern/presentation/screens/security/vault_lock_screen.dart';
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

  /// Deliberate countdown duration forwarded to [VaultLockScreen]'s wipe
  /// confirmation dialog (defaults to 10 seconds; injectable for tests).
  final Duration wipeCountdownDuration;

  const VaultGateApp({
    super.key,
    required this.vaultService,
    required this.prefs,
    this.securityChannel = AndroidSecurityChannel.instance,
    this.unlockedAppBuilder,
    this.monotonicElapsedProvider,
    this.wipeCountdownDuration = const Duration(seconds: 10),
  });

  @override
  State<VaultGateApp> createState() => _VaultGateAppState();
}

class _VaultGateAppState extends State<VaultGateApp>
    with WidgetsBindingObserver {
  late VaultStatus _status;
  late VaultAutoLockTimeout _autoLockTimeout;
  late bool _flagSecureEnabled;

  int _sessionEpoch = 0;
  final Stopwatch _backgroundStopwatch = Stopwatch();
  Duration? _backgroundStartElapsed;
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

  void _startBackgroundTimer() {
    if (_isBackgrounded) return;
    _isBackgrounded = true;
    if (widget.monotonicElapsedProvider != null) {
      _backgroundStartElapsed = widget.monotonicElapsedProvider!();
    } else {
      _backgroundStopwatch
        ..reset()
        ..start();
    }
  }

  Duration? _stopAndReadBackgroundElapsed() {
    if (!_isBackgrounded) return null;
    _isBackgrounded = false;
    if (widget.monotonicElapsedProvider != null) {
      final start = _backgroundStartElapsed;
      _backgroundStartElapsed = null;
      if (start == null) return null;
      final delta = widget.monotonicElapsedProvider!() - start;
      return delta.isNegative ? Duration.zero : delta;
    }
    _backgroundStopwatch.stop();
    final elapsed = _backgroundStopwatch.elapsed;
    _backgroundStopwatch.reset();
    return elapsed;
  }

  void _resetBackgroundTimer() {
    _isBackgrounded = false;
    _backgroundStartElapsed = null;
    _backgroundStopwatch
      ..stop()
      ..reset();
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);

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
      return;
    }

    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      if (_autoLockTimeout == VaultAutoLockTimeout.immediate) {
        unawaited(_lockVault());
      } else if (_autoLockTimeout.duration != null) {
        _startBackgroundTimer();
      }
      return;
    }

    if (state == AppLifecycleState.resumed) {
      final elapsed = _stopAndReadBackgroundElapsed();
      final threshold = _autoLockTimeout.duration;
      if (elapsed != null && threshold != null && elapsed >= threshold) {
        unawaited(_lockVault());
      }
    }
  }

  Future<void> _handleCreateVault(String passphrase) async {
    final database = await widget.vaultService.createVault(
      passphrase,
      deleteLegacyPlaintext: true,
      prefs: widget.prefs,
    );
    await _activateUnlockedSession(database);
  }

  Future<void> _handleUnlockVault(String passphrase) async {
    final database = await widget.vaultService.unlockVault(passphrase);
    await _activateUnlockedSession(database);
  }

  Future<void> _activateUnlockedSession(AppDatabase database) async {
    final initData = await InitializationService.initializeWithDatabase(
      database,
      widget.vaultService.dataPath,
    );
    final cipherVersion = await database.readCipherVersion();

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
      _aiDataSharingConsent = aiDataSharingConsent;
      _llmService = llmService;
      _importService = importService;
      _resetBackgroundTimer();
      _sessionEpoch++;
      _status = VaultStatus.unlocked;
    });

    // Apply the user's screenshot-blocking preference only after unlocking.
    unawaited(widget.securityChannel.setFlagSecure(_flagSecureEnabled));
  }

  Future<void> _lockVault({VaultStatus nextStatus = VaultStatus.locked}) async {
    final db = _database;
    _llmService?.cancelActiveRequest();
    InitializationService.reset();
    _resetBackgroundTimer();

    // Immediately force FLAG_SECURE on whenever returning to any lock screen.
    unawaited(widget.securityChannel.setFlagSecure(true));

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

  Future<void> _wipeVault() async {
    if (_status == VaultStatus.unlocked || _database != null) {
      await _lockVault(nextStatus: VaultStatus.locked);
    } else {
      unawaited(widget.securityChannel.setFlagSecure(true));
    }
    await widget.vaultService.wipeVault(prefs: widget.prefs);
    if (mounted) {
      setState(() {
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
    );
  }

  @override
  Widget build(BuildContext context) {
    if (_status != VaultStatus.unlocked || _database == null) {
      final VaultLockMode lockMode;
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
      final isCreate = lockMode == VaultLockMode.create;
      final isOrphaned = lockMode == VaultLockMode.orphanedRecovery;
      return MaterialApp(
        title: 'NativeTavern',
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
          key: ValueKey<String>('vault-lock-${lockMode.name}'),
          mode: lockMode,
          hasLegacyUnencryptedDb:
              isCreate && widget.vaultService.hasLegacyPlaintextDatabase(),
          getRemainingBackoff: lockMode == VaultLockMode.unlock
              ? widget.vaultService.getRemainingBackoff
              : null,
          wipeCountdownDuration: widget.wipeCountdownDuration,
          onSubmit: isOrphaned
              ? null
              : (isCreate ? _handleCreateVault : _handleUnlockVault),
          onWipeVault: isCreate ? null : _wipeVault,
        ),
      );
    }

    final controller = _buildVaultController();
    return ProviderScope(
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
    );
  }
}
