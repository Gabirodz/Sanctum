import 'dart:io';

import 'package:drift/drift.dart' show DriftWrappedException;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/core/security/vault_device_pepper.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_metadata.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:path/path.dart' as p;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:sqlcipher_flutter_libs/sqlcipher_flutter_libs.dart';
import 'package:sqlite3/open.dart';
import 'package:sqlite3/sqlite3.dart';

/// Lifecycle state of the local SQLCipher-encrypted vault.
enum VaultStatus {
  /// No encrypted vault exists yet and the user must create one.
  needsSetup,

  /// An encrypted vault exists on disk and requires the passphrase to unlock.
  locked,

  /// An encrypted `vault.sqlite` file exists without its metadata file
  /// (`vault_meta.json`), requiring explicit user intervention.
  orphaned,

  /// The encrypted vault is currently unlocked and ready for app usage.
  unlocked,
}

/// Non-secret user preference controlling how quickly the encrypted vault
/// automatically locks after the app moves to the background.
enum VaultAutoLockTimeout {
  immediate(
    storageValue: 'immediate',
    label: 'Immediate',
    duration: Duration.zero,
  ),
  oneMinute(
    storageValue: '1m',
    label: '1 minute',
    duration: Duration(minutes: 1),
  ),
  fiveMinutes(
    storageValue: '5m',
    label: '5 minutes',
    duration: Duration(minutes: 5),
  ),
  fifteenMinutes(
    storageValue: '15m',
    label: '15 minutes',
    duration: Duration(minutes: 15),
  ),
  never(
    storageValue: 'never',
    label: 'Never',
    duration: null,
  );

  /// Stable serialized string persisted in non-secret boot preferences.
  final String storageValue;

  /// Human-readable display label shown in Security Settings.
  final String label;

  /// Duration after backgrounding before locking, or `null` when disabled.
  final Duration? duration;

  const VaultAutoLockTimeout({
    required this.storageValue,
    required this.label,
    required this.duration,
  });

  /// Non-secret `SharedPreferences` key for persisting auto-lock timeout.
  static const String prefsKey = 'vault_auto_lock_timeout';

  /// Serializes this timeout to its stable storage string.
  String toStorageValue() => storageValue;

  /// Deserializes a stored value or enum name, falling back to [fallback].
  static VaultAutoLockTimeout fromStorageValue(
    String? raw, {
    VaultAutoLockTimeout fallback = VaultAutoLockTimeout.fiveMinutes,
  }) {
    if (raw == null || raw.isEmpty) {
      return fallback;
    }
    for (final value in VaultAutoLockTimeout.values) {
      if (value.storageValue == raw || value.name == raw) {
        return value;
      }
    }
    return fallback;
  }
}

/// Thrown when a user-supplied passphrase cannot decrypt or verify the vault
/// or an encrypted backup payload.
class InvalidVaultPassphraseException implements Exception {
  final String message;

  const InvalidVaultPassphraseException([
    this.message = 'Incorrect vault passphrase.',
  ]);

  @override
  String toString() => message;
}

/// Thrown when a keystore-bound vault cannot be unlocked because the device
/// hardware keystore secret (pepper) is missing or unreadable.
class VaultKeystoreUnavailableException implements Exception {
  final String message;

  const VaultKeystoreUnavailableException([
    this.message =
        'Device keystore secret is missing or unavailable. This vault is '
        'bound to this device keystore and cannot be unlocked without it.',
  ]);

  @override
  String toString() => message;
}

/// Thrown when consecutive failed unlock attempts have triggered an exponential
/// backoff cooldown.
class VaultLockedOutException implements Exception {
  final Duration remaining;
  final int failedAttempts;
  final String message;

  VaultLockedOutException({
    required this.remaining,
    this.failedAttempts = 0,
    String? message,
  }) : message = message ?? _buildMessage(remaining);

  static String _buildMessage(Duration remaining) {
    final seconds = (remaining.inMilliseconds / 1000).ceil().clamp(1, 3600);
    return 'Too many failed attempts. Try again in ${seconds}s.';
  }

  @override
  String toString() => message;
}

/// Thrown when an existing `vault.sqlite` file is present without its
/// corresponding `vault_meta.json` (or `.pending`) metadata file, refusing
/// automatic deletion or overwrite.
class OrphanedVaultException implements Exception {
  final String message;

  const OrphanedVaultException([
    this.message =
        'An encrypted vault database (vault.sqlite) exists without its '
        'metadata file (vault_meta.json). Refusing to delete or overwrite '
        'existing vault data automatically.',
  ]);

  @override
  String toString() => message;
}

/// Persistent exponential backoff throttle for failed vault unlock attempts.
///
/// After 3 consecutive failures, enforces delays of:
/// `2s -> 5s -> 15s -> 30s -> 60s` (capped at 60s).
///
/// State is persisted in [SharedPreferences] so force-killing the app does not
/// reset the failure counter or active lockout, and also guarded in-process
/// with a monotonic timer so wall-clock rollback cannot bypass an active
/// cooldown.
class VaultUnlockThrottle {
  static const String failedAttemptsPrefsKey = 'vault_failed_attempts';
  static const String backoffUntilMsPrefsKey = 'vault_backoff_until_ms';

  /// Number of consecutive failures required before backoff activates.
  static const int attemptsBeforeBackoff = 3;

  /// Exponential backoff schedule applied starting at the 3rd failure.
  static const List<Duration> backoffSteps = <Duration>[
    Duration(seconds: 2),
    Duration(seconds: 5),
    Duration(seconds: 15),
    Duration(seconds: 30),
    Duration(seconds: 60),
  ];

  final SharedPreferences? _prefs;
  final DateTime Function() _nowProvider;
  final Duration Function()? _monotonicElapsedProvider;
  final bool _useRealStopwatch;

  final Stopwatch _inProcessStopwatch = Stopwatch();
  Duration? _activeLockDuration;
  Duration? _monotonicLockStart;

  int _memoryFailedAttempts = 0;
  int _memoryBackoffUntilMs = 0;

  VaultUnlockThrottle({
    SharedPreferences? prefs,
    DateTime Function()? nowProvider,
    Duration Function()? monotonicElapsedProvider,
  })  : _prefs = prefs,
        _nowProvider = nowProvider ?? DateTime.now,
        _monotonicElapsedProvider = monotonicElapsedProvider,
        _useRealStopwatch =
            nowProvider == null && monotonicElapsedProvider == null;

  /// Returns the scheduled backoff duration for [attempts] consecutive
  /// failures.
  static Duration backoffForAttempts(int attempts) {
    if (attempts < attemptsBeforeBackoff) {
      return Duration.zero;
    }
    final index =
        (attempts - attemptsBeforeBackoff).clamp(0, backoffSteps.length - 1);
    return backoffSteps[index];
  }

  /// Current consecutive failed unlock attempt count.
  int get failedAttempts {
    final prefs = _prefs;
    if (prefs != null) {
      return prefs.getInt(failedAttemptsPrefsKey) ?? 0;
    }
    return _memoryFailedAttempts;
  }

  int get _backoffUntilMs {
    final prefs = _prefs;
    if (prefs != null) {
      return prefs.getInt(backoffUntilMsPrefsKey) ?? 0;
    }
    return _memoryBackoffUntilMs;
  }

  /// Returns the remaining cooldown duration, or [Duration.zero] if unlock
  /// attempts are currently permitted.
  Duration getRemainingBackoff() {
    final attempts = failedAttempts;
    if (attempts < attemptsBeforeBackoff) {
      return Duration.zero;
    }

    final maxForAttempts = backoffForAttempts(attempts);
    var persistedRemaining = Duration.zero;
    final untilMs = _backoffUntilMs;
    if (untilMs > 0) {
      final diffMs = untilMs - _nowProvider().millisecondsSinceEpoch;
      if (diffMs > 0) {
        final clampedMs = diffMs > maxForAttempts.inMilliseconds
            ? maxForAttempts.inMilliseconds
            : diffMs;
        persistedRemaining = Duration(milliseconds: clampedMs);
      }
    }

    var monotonicRemaining = Duration.zero;
    final lockDuration = _activeLockDuration;
    if (lockDuration != null) {
      final Duration elapsed;
      if (_monotonicElapsedProvider != null && _monotonicLockStart != null) {
        final rawElapsed = _monotonicElapsedProvider() - _monotonicLockStart!;
        elapsed = rawElapsed.isNegative ? Duration.zero : rawElapsed;
      } else if (_useRealStopwatch && _inProcessStopwatch.isRunning) {
        elapsed = _inProcessStopwatch.elapsed;
      } else {
        elapsed = lockDuration;
      }

      if (elapsed < lockDuration) {
        monotonicRemaining = lockDuration - elapsed;
      } else {
        _activeLockDuration = null;
        _monotonicLockStart = null;
        _inProcessStopwatch
          ..stop()
          ..reset();
      }
    }

    return persistedRemaining >= monotonicRemaining
        ? persistedRemaining
        : monotonicRemaining;
  }

  /// Increments the consecutive failure counter and arms the backoff timer if
  /// the failure threshold has been reached.
  Future<Duration> recordFailure() async {
    final nextAttempts = failedAttempts + 1;
    final delay = backoffForAttempts(nextAttempts);
    final untilMs = delay > Duration.zero
        ? _nowProvider().millisecondsSinceEpoch + delay.inMilliseconds
        : 0;

    _memoryFailedAttempts = nextAttempts;
    _memoryBackoffUntilMs = untilMs;

    if (delay > Duration.zero) {
      if (_monotonicElapsedProvider != null) {
        _activeLockDuration = delay;
        _monotonicLockStart = _monotonicElapsedProvider();
      } else if (_useRealStopwatch) {
        _activeLockDuration = delay;
        _inProcessStopwatch
          ..reset()
          ..start();
      } else {
        _activeLockDuration = null;
        _monotonicLockStart = null;
      }
    } else {
      _activeLockDuration = null;
      _monotonicLockStart = null;
      _inProcessStopwatch
        ..stop()
        ..reset();
    }

    final prefs = _prefs;
    if (prefs != null) {
      await prefs.setInt(failedAttemptsPrefsKey, nextAttempts);
      if (untilMs > 0) {
        await prefs.setInt(backoffUntilMsPrefsKey, untilMs);
      } else {
        await prefs.remove(backoffUntilMsPrefsKey);
      }
    }

    return delay;
  }

  /// Resets the failure counter and clears any active backoff window.
  Future<void> reset() async {
    _memoryFailedAttempts = 0;
    _memoryBackoffUntilMs = 0;
    _activeLockDuration = null;
    _monotonicLockStart = null;
    _inProcessStopwatch
      ..stop()
      ..reset();

    final prefs = _prefs;
    if (prefs != null) {
      await prefs.remove(failedAttemptsPrefsKey);
      await prefs.remove(backoffUntilMsPrefsKey);
    }
  }
}

/// Factory callback that opens an encrypted [AppDatabase] at [file] with a
/// 64-character hexadecimal [rawKeyHex].
typedef EncryptedDatabaseOpener = AppDatabase Function(
  File file,
  String rawKeyHex,
);

/// Callback that verifies an opened [AppDatabase] can actually be decrypted
/// and queried.
typedef DatabaseVerifier = Future<void> Function(AppDatabase db);

/// Callback that re-keys an open encrypted [AppDatabase] with [newRawKeyHex].
typedef DatabaseRekeyer = Future<void> Function(
  AppDatabase db,
  String newRawKeyHex,
);

/// Immutable snapshot of vault security settings and encryption status shown in
/// `SecuritySettingsScreen`.
@immutable
class VaultSecurityState {
  /// Active SQLCipher version string (e.g. `4.6.1 community`), or `null` when
  /// running without native SQLCipher (such as in host unit tests).
  final String? cipherVersion;

  /// Whether the active database is backed by an encrypted vault.
  final bool isEncrypted;

  /// Current auto-lock timeout preference.
  final VaultAutoLockTimeout autoLockTimeout;

  /// Whether Android `FLAG_SECURE` screenshot/recents blocking is enabled.
  final bool flagSecureEnabled;

  const VaultSecurityState({
    this.cipherVersion,
    this.isEncrypted = true,
    this.autoLockTimeout = VaultAutoLockTimeout.fiveMinutes,
    this.flagSecureEnabled = true,
  });

  VaultSecurityState copyWith({
    String? cipherVersion,
    bool clearCipherVersion = false,
    bool? isEncrypted,
    VaultAutoLockTimeout? autoLockTimeout,
    bool? flagSecureEnabled,
  }) {
    return VaultSecurityState(
      cipherVersion:
          clearCipherVersion ? null : (cipherVersion ?? this.cipherVersion),
      isEncrypted: isEncrypted ?? this.isEncrypted,
      autoLockTimeout: autoLockTimeout ?? this.autoLockTimeout,
      flagSecureEnabled: flagSecureEnabled ?? this.flagSecureEnabled,
    );
  }
}

/// Controller contract consumed by `SecuritySettingsScreen` and provided by
/// the root vault gate inside `ProviderScope`.
abstract class VaultController {
  /// Current security settings and encryption status snapshot.
  VaultSecurityState get securityState;

  /// Immediately locks the active vault and returns to the lock screen.
  Future<void> lockVault();

  /// Updates and persists the auto-lock timeout preference.
  Future<void> setAutoLockTimeout(VaultAutoLockTimeout timeout);

  /// Verifies [currentPassphrase] and re-encrypts the vault with
  /// [newPassphrase].
  Future<void> changePassphrase({
    required String currentPassphrase,
    required String newPassphrase,
  });

  /// Updates and persists Android `FLAG_SECURE` screenshot blocking.
  Future<void> setFlagSecureEnabled(bool enabled);

  /// Permanently wipes all local vault data and resets to first-run setup.
  Future<void> wipeVault();
}

/// Convenience callback-backed [VaultController] for wiring or widget tests.
class CallbackVaultController implements VaultController {
  VaultSecurityState _securityState;
  final Future<void> Function()? _onLockVault;
  final Future<void> Function(VaultAutoLockTimeout timeout)?
      _onSetAutoLockTimeout;
  final Future<void> Function({
    required String currentPassphrase,
    required String newPassphrase,
  })? _onChangePassphrase;
  final Future<void> Function(bool enabled)? _onSetFlagSecureEnabled;
  final Future<void> Function()? _onWipeVault;

  CallbackVaultController({
    VaultSecurityState initialState = const VaultSecurityState(),
    Future<void> Function()? onLockVault,
    Future<void> Function(VaultAutoLockTimeout timeout)? onSetAutoLockTimeout,
    Future<void> Function({
      required String currentPassphrase,
      required String newPassphrase,
    })? onChangePassphrase,
    Future<void> Function(bool enabled)? onSetFlagSecureEnabled,
    Future<void> Function()? onWipeVault,
  })  : _securityState = initialState,
        _onLockVault = onLockVault,
        _onSetAutoLockTimeout = onSetAutoLockTimeout,
        _onChangePassphrase = onChangePassphrase,
        _onSetFlagSecureEnabled = onSetFlagSecureEnabled,
        _onWipeVault = onWipeVault;

  @override
  VaultSecurityState get securityState => _securityState;

  @override
  Future<void> lockVault() async {
    await _onLockVault?.call();
  }

  @override
  Future<void> setAutoLockTimeout(VaultAutoLockTimeout timeout) async {
    await _onSetAutoLockTimeout?.call(timeout);
    _securityState = _securityState.copyWith(autoLockTimeout: timeout);
  }

  @override
  Future<void> changePassphrase({
    required String currentPassphrase,
    required String newPassphrase,
  }) async {
    await _onChangePassphrase?.call(
      currentPassphrase: currentPassphrase,
      newPassphrase: newPassphrase,
    );
  }

  @override
  Future<void> setFlagSecureEnabled(bool enabled) async {
    await _onSetFlagSecureEnabled?.call(enabled);
    _securityState = _securityState.copyWith(flagSecureEnabled: enabled);
  }

  @override
  Future<void> wipeVault() async {
    await _onWipeVault?.call();
  }
}

/// Riverpod provider exposing the active [VaultController] when running inside
/// the vault gate. Overridden in `ProviderScope` by the app shell.
final vaultControllerProvider = Provider<VaultController?>((ref) => null);

/// Coordinates creation, unlocking, re-keying, wiping, and legacy plaintext
/// purging for NativeTavern's SQLCipher-encrypted local vault.
class VaultService {
  /// Non-secret `SharedPreferences` key for persisting Android `FLAG_SECURE`.
  static const String flagSecurePrefsKey = 'vault_flag_secure_enabled';

  /// Legacy plaintext `SharedPreferences` keys purged when initializing or
  /// wiping the encrypted vault.
  static const Set<String> legacyPlaintextPrefKeys = <String>{
    'llm_config',
    'app_settings',
    'connection_profiles',
    'global_chat_background',
    'custom_themes',
  };

  /// Legacy plaintext `SharedPreferences` key prefixes purged alongside
  /// [legacyPlaintextPrefKeys].
  static const List<String> legacyPlaintextPrefPrefixes = <String>[
    'llm_provider_config_',
    'character_background_',
  ];

  static bool _sqlCipherAndroidLoaded = false;

  final String dataPath;
  final EncryptedDatabaseOpener _databaseOpener;
  final DatabaseVerifier _databaseVerifier;
  final DatabaseRekeyer _databaseRekeyer;
  final SharedPreferences? _prefs;
  final VaultDevicePepperStore? _devicePepperStore;
  final int _kdfIterations;
  final VaultUnlockThrottle _unlockThrottle;

  VaultService(
    this.dataPath, {
    EncryptedDatabaseOpener? databaseOpener,
    DatabaseVerifier? databaseVerifier,
    DatabaseRekeyer? databaseRekeyer,
    SharedPreferences? prefs,
    VaultDevicePepperStore? devicePepperStore,
    int kdfIterations = VaultKeyDerivation.defaultIterations,
    DateTime Function()? nowProvider,
    Duration Function()? monotonicElapsedProvider,
  })  : _databaseOpener = databaseOpener ?? AppDatabase.encrypted,
        _databaseVerifier = databaseVerifier ?? _defaultDatabaseVerifier,
        _databaseRekeyer = databaseRekeyer ?? _defaultDatabaseRekeyer,
        _prefs = prefs,
        _devicePepperStore = devicePepperStore ??
            (!kIsWeb && Platform.isAndroid
                ? SecureStorageVaultDevicePepperStore()
                : null),
        _kdfIterations = kdfIterations,
        _unlockThrottle = VaultUnlockThrottle(
          prefs: prefs,
          nowProvider: nowProvider,
          monotonicElapsedProvider: monotonicElapsedProvider,
        ) {
    if (_kdfIterations <= 0) {
      throw ArgumentError.value(
        kdfIterations,
        'kdfIterations',
        'KDF iteration count must be positive.',
      );
    }
  }

  /// Encrypted SQLCipher database file path.
  File get vaultFile => File(p.join(dataPath, 'vault.sqlite'));

  /// Non-secret vault metadata file path (`vault_meta.json`).
  File get vaultMetaFile => File(p.join(dataPath, VaultMetadata.defaultFileName));

  /// Pending metadata written prior to `PRAGMA rekey` for crash-safe atomic
  /// passphrase changes (`vault_meta.json.pending`).
  File get pendingVaultMetaFile =>
      File(p.join(dataPath, '${VaultMetadata.defaultFileName}.pending'));

  /// Legacy unencrypted database file path (`database.sqlite`).
  File get legacyPlaintextDbFile => File(p.join(dataPath, 'database.sqlite'));

  /// Ensures `libsqlcipher.so` is loaded and registered with `package:sqlite3`
  /// on Android before opening any encrypted database.
  ///
  /// Idempotent: subsequent calls return immediately once loaded.
  static Future<void> ensureSqlCipherAndroidLoaded() async {
    if (_sqlCipherAndroidLoaded || kIsWeb || !Platform.isAndroid) {
      return;
    }
    await applyWorkaroundToOpenSqlCipherOnOldAndroidVersions();
    open.overrideFor(OperatingSystem.android, openCipherOnAndroid);
    _sqlCipherAndroidLoaded = true;
  }

  /// Returns `true` when `vault.sqlite` and either `vault_meta.json` or
  /// `vault_meta.json.pending` exist.
  bool hasExistingVault() {
    return vaultFile.existsSync() &&
        (vaultMetaFile.existsSync() || pendingVaultMetaFile.existsSync());
  }

  /// Returns `true` when `vault.sqlite` exists on disk without either
  /// `vault_meta.json` or `vault_meta.json.pending`.
  bool hasOrphanedVaultFile() {
    return vaultFile.existsSync() &&
        !vaultMetaFile.existsSync() &&
        !pendingVaultMetaFile.existsSync();
  }

  /// Returns `true` when a legacy unencrypted `database.sqlite` exists.
  bool hasLegacyPlaintextDatabase() {
    return legacyPlaintextDbFile.existsSync();
  }

  /// Remaining failed-unlock cooldown duration, or [Duration.zero] when unlock
  /// attempts are currently permitted.
  Duration getRemainingBackoff() => _unlockThrottle.getRemainingBackoff();

  /// Number of consecutive failed unlock attempts currently recorded.
  int get failedUnlockAttempts => _unlockThrottle.failedAttempts;

  /// Removes all legacy plaintext secret and configuration keys from [prefs].
  Future<void> purgePlaintextPrefs(SharedPreferences prefs) async {
    final keysToRemove = <String>[
      for (final key in prefs.getKeys())
        if (legacyPlaintextPrefKeys.contains(key) ||
            legacyPlaintextPrefPrefixes.any(key.startsWith))
          key,
    ];
    for (final key in keysToRemove) {
      await prefs.remove(key);
    }
  }

  /// Creates and opens a fresh SQLCipher-encrypted vault protected by
  /// [passphrase], persisting its non-secret salt/KDF parameters atomically to
  /// [vaultMetaFile].
  ///
  /// Refuses to overwrite an orphaned `vault.sqlite` (when `vault_meta.json` is
  /// missing) by throwing [OrphanedVaultException] unless [allowOverwriteOrphan]
  /// is explicitly `true`.
  Future<AppDatabase> createVault(
    String passphrase, {
    bool deleteLegacyPlaintext = true,
    SharedPreferences? prefs,
    bool allowOverwriteOrphan = false,
  }) async {
    final validationError = VaultKeyDerivation.validatePassphrase(passphrase);
    if (validationError != null) {
      throw ArgumentError(validationError);
    }

    if (hasOrphanedVaultFile() && !allowOverwriteOrphan) {
      throw const OrphanedVaultException();
    }

    await Directory(dataPath).create(recursive: true);

    if (deleteLegacyPlaintext) {
      await _deleteSqliteFiles(legacyPlaintextDbFile);
      final effectivePrefs = prefs ?? _prefs;
      if (effectivePrefs != null) {
        await purgePlaintextPrefs(effectivePrefs);
      }
    }

    // Remove any partial or explicitly-confirmed vault artifacts before creating fresh.
    await _deleteVaultArtifacts();

    Uint8List? pepper;
    var keystoreBound = false;
    var createdFreshPepper = false;
    final pepperStore = _devicePepperStore;
    if (pepperStore != null) {
      final existingPepper = await pepperStore.readPepper();
      if (existingPepper != null && existingPepper.isNotEmpty) {
        pepper = existingPepper;
        keystoreBound = true;
      } else {
        final generatedPepper = await pepperStore.getOrCreatePepper();
        if (generatedPepper.isNotEmpty) {
          pepper = generatedPepper;
          keystoreBound = true;
          createdFreshPepper = true;
        }
      }
    }

    final metadata = VaultMetadata.create(
      iterations: _kdfIterations,
      keystoreBound: keystoreBound,
    );

    final String rawKeyHex;
    try {
      rawKeyHex = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: passphrase,
        salt: metadata.saltBytes,
        iterations: metadata.iterations,
        devicePepper: pepper,
      );
    } finally {
      if (pepper != null) {
        VaultKeyDerivation.zeroFill(pepper);
      }
    }

    AppDatabase? database;
    try {
      database = _databaseOpener(vaultFile, rawKeyHex);
      await _databaseVerifier(database);
      await metadata.writeAtomically(vaultMetaFile);
      await _unlockThrottle.reset();
      return database;
    } catch (_) {
      await _safeCloseDatabase(database);
      await _deleteVaultArtifacts();
      if (createdFreshPepper && pepperStore != null) {
        await pepperStore.deletePepper();
      }
      rethrow;
    }
  }

  /// Unlocks and verifies the existing SQLCipher-encrypted vault using
  /// [passphrase].
  ///
  /// Enforces exponential backoff before running PBKDF2, recovers cleanly from
  /// an interrupted atomic rekey via [pendingVaultMetaFile], and fails closed
  /// with [VaultKeystoreUnavailableException] if a keystore-bound vault's
  /// device secret is missing.
  Future<AppDatabase> unlockVault(String passphrase) async {
    VaultMetadata? currentMetadata;
    FormatException? currentMetadataError;
    try {
      currentMetadata = await VaultMetadata.readFromFile(vaultMetaFile);
    } on FormatException catch (error) {
      currentMetadataError = error;
    }

    final pendingMetadata =
        await VaultMetadata.readFromFile(pendingVaultMetaFile);

    if (!vaultFile.existsSync() ||
        (currentMetadata == null && pendingMetadata == null)) {
      if (currentMetadataError != null) {
        throw currentMetadataError;
      }
      if (hasOrphanedVaultFile()) {
        throw const OrphanedVaultException();
      }
      throw StateError('No existing encrypted vault found at $dataPath.');
    }

    final remainingBackoff = getRemainingBackoff();
    if (remainingBackoff > Duration.zero) {
      throw VaultLockedOutException(
        remaining: remainingBackoff,
        failedAttempts: _unlockThrottle.failedAttempts,
      );
    }

    if (passphrase.isEmpty) {
      await _unlockThrottle.recordFailure();
      throw const InvalidVaultPassphraseException('Incorrect vault passphrase.');
    }

    if (currentMetadata != null) {
      try {
        final database = await _openAndVerifyWithMetadata(
          passphrase: passphrase,
          metadata: currentMetadata,
        );
        // Active metadata opened cleanly; drop any stale pending metadata left
        // from an aborted rekey before PRAGMA rekey took effect.
        if (pendingVaultMetaFile.existsSync()) {
          await _deleteFileIfExists(pendingVaultMetaFile);
        }
        await _unlockThrottle.reset();
        return database;
      } on InvalidVaultPassphraseException {
        if (pendingMetadata == null) {
          await _unlockThrottle.recordFailure();
          rethrow;
        }
        // Fallback to pending metadata (crash occurred after PRAGMA rekey
        // completed, before vault_meta.json.pending was promoted).
        try {
          final database = await _openAndVerifyWithMetadata(
            passphrase: passphrase,
            metadata: pendingMetadata,
          );
          await _promotePendingMetadataFile();
          await _unlockThrottle.reset();
          return database;
        } on InvalidVaultPassphraseException {
          await _unlockThrottle.recordFailure();
          rethrow;
        }
      }
    }

    // Only pending metadata survived; recover and promote if it decrypts cleanly.
    try {
      final database = await _openAndVerifyWithMetadata(
        passphrase: passphrase,
        metadata: pendingMetadata!,
      );
      await _promotePendingMetadataFile();
      await _unlockThrottle.reset();
      return database;
    } on InvalidVaultPassphraseException {
      await _unlockThrottle.recordFailure();
      rethrow;
    }
  }

  /// Re-encrypts [openDatabase] with a fresh salt and key derived from
  /// [newPassphrase] after verifying [currentPassphrase] against the vault on
  /// disk.
  ///
  /// Writes `vault_meta.json.pending` before invoking `PRAGMA rekey` and
  /// promotes it atomically after the rekey completes so a crash mid-rekey
  /// never causes permanent lockout.
  Future<void> rekeyVault({
    required AppDatabase openDatabase,
    required String currentPassphrase,
    required String newPassphrase,
  }) async {
    final validationError = VaultKeyDerivation.validatePassphrase(newPassphrase);
    if (validationError != null) {
      throw ArgumentError(validationError);
    }

    final existingMetadata = await VaultMetadata.readFromFile(vaultMetaFile) ??
        await VaultMetadata.readFromFile(pendingVaultMetaFile);
    if (existingMetadata == null || !vaultFile.existsSync()) {
      throw StateError('No existing encrypted vault found at $dataPath.');
    }

    if (currentPassphrase.isEmpty) {
      throw const InvalidVaultPassphraseException(
        'Current vault passphrase is incorrect.',
      );
    }

    final pepper = await _readRequiredPepperIfBound(existingMetadata);
    try {
      final currentKeyHex = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: currentPassphrase,
        salt: existingMetadata.saltBytes,
        iterations: existingMetadata.iterations,
        devicePepper: pepper,
      );

      // Verify current passphrase with a short-lived handle that closes before
      // PRAGMA rekey acquires an exclusive write lock on openDatabase.
      AppDatabase? verificationDb;
      try {
        verificationDb = _databaseOpener(vaultFile, currentKeyHex);
        await _databaseVerifier(verificationDb);
      } on InvalidVaultPassphraseException {
        throw const InvalidVaultPassphraseException(
          'Current vault passphrase is incorrect.',
        );
      } on SqliteException {
        throw const InvalidVaultPassphraseException(
          'Current vault passphrase is incorrect.',
        );
      } on DriftWrappedException catch (error) {
        if (error.cause is SqliteException) {
          throw const InvalidVaultPassphraseException(
            'Current vault passphrase is incorrect.',
          );
        }
        rethrow;
      } finally {
        await _safeCloseDatabase(verificationDb);
      }

      final newMetadata = VaultMetadata.create(
        iterations: _kdfIterations,
        keystoreBound: existingMetadata.keystoreBound,
      ).copyWith(createdAt: existingMetadata.createdAt);

      final newKeyHex = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: newPassphrase,
        salt: newMetadata.saltBytes,
        iterations: newMetadata.iterations,
        devicePepper: pepper,
      );

      // Persist pending metadata BEFORE mutating the SQLCipher key so a crash
      // after PRAGMA rekey can still recover cleanly on the next unlock.
      await newMetadata.writeAtomically(pendingVaultMetaFile);

      try {
        await _databaseRekeyer(openDatabase, newKeyHex);
      } catch (_) {
        await _deleteFileIfExists(pendingVaultMetaFile);
        await _deleteFileIfExists(File('${pendingVaultMetaFile.path}.tmp'));
        rethrow;
      }

      try {
        await openDatabase.checkpointWal();
      } catch (_) {
        // Best-effort WAL flush (ignored for in-memory test databases).
      }

      await _promotePendingMetadataFile();
    } finally {
      if (pepper != null) {
        VaultKeyDerivation.zeroFill(pepper);
      }
    }
  }

  /// Permanently deletes all local encrypted vault files, legacy plaintext
  /// database files, device keystore pepper, unlock throttle state, and legacy
  /// plaintext `SharedPreferences` keys.
  Future<void> wipeVault({SharedPreferences? prefs}) async {
    await _deleteVaultArtifacts();
    await _deleteSqliteFiles(legacyPlaintextDbFile);
    if (_devicePepperStore != null) {
      await _devicePepperStore.deletePepper();
    }
    await _unlockThrottle.reset();

    final effectivePrefs = prefs ?? _prefs;
    if (effectivePrefs != null) {
      await purgePlaintextPrefs(effectivePrefs);
    }
  }

  /// Overwrites every byte of [file] in place with zeros and flushes to disk.
  ///
  /// Best-effort helper invoked prior to deleting sensitive local database
  /// files (such as legacy plaintext `database.sqlite` and wiped vault files).
  @visibleForTesting
  static Future<void> zeroOverwriteFile(File file) async {
    if (!file.existsSync()) {
      return;
    }
    try {
      final length = await file.length();
      if (length <= 0) {
        return;
      }
      final raf = await file.open(mode: FileMode.append);
      try {
        await raf.setPosition(0);
        const chunkSize = 64 * 1024;
        final zeros = Uint8List(chunkSize);
        var remaining = length;
        while (remaining > 0) {
          final toWrite = remaining < chunkSize ? remaining : chunkSize;
          await raf.writeFrom(zeros, 0, toWrite);
          remaining -= toWrite;
        }
        await raf.flush();
      } finally {
        await raf.close();
      }
    } catch (_) {
      // Best-effort overwrite; caller still proceeds with deletion.
    }
  }

  Future<Uint8List?> _readRequiredPepperIfBound(VaultMetadata metadata) async {
    if (!metadata.keystoreBound) {
      return null;
    }
    final pepperStore = _devicePepperStore;
    if (pepperStore == null) {
      throw const VaultKeystoreUnavailableException();
    }
    try {
      final pepper = await pepperStore.readPepper();
      if (pepper == null || pepper.isEmpty) {
        throw const VaultKeystoreUnavailableException();
      }
      return pepper;
    } on PlatformException {
      throw const VaultKeystoreUnavailableException();
    } on FormatException {
      throw const VaultKeystoreUnavailableException();
    }
  }

  Future<AppDatabase> _openAndVerifyWithMetadata({
    required String passphrase,
    required VaultMetadata metadata,
  }) async {
    final pepper = await _readRequiredPepperIfBound(metadata);
    final String rawKeyHex;
    try {
      rawKeyHex = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: passphrase,
        salt: metadata.saltBytes,
        iterations: metadata.iterations,
        devicePepper: pepper,
      );
    } finally {
      if (pepper != null) {
        VaultKeyDerivation.zeroFill(pepper);
      }
    }

    AppDatabase? database;
    try {
      database = _databaseOpener(vaultFile, rawKeyHex);
      await _databaseVerifier(database);
      return database;
    } on InvalidVaultPassphraseException {
      await _safeCloseDatabase(database);
      rethrow;
    } on SqliteException {
      await _safeCloseDatabase(database);
      throw const InvalidVaultPassphraseException('Incorrect vault passphrase.');
    } on DriftWrappedException catch (error) {
      await _safeCloseDatabase(database);
      if (error.cause is SqliteException) {
        throw const InvalidVaultPassphraseException(
          'Incorrect vault passphrase.',
        );
      }
      rethrow;
    } catch (_) {
      await _safeCloseDatabase(database);
      rethrow;
    }
  }

  Future<void> _promotePendingMetadataFile() async {
    if (!pendingVaultMetaFile.existsSync()) {
      return;
    }
    try {
      await pendingVaultMetaFile.rename(vaultMetaFile.path);
    } on FileSystemException {
      final pendingMeta = await VaultMetadata.readFromFile(pendingVaultMetaFile);
      if (pendingMeta != null) {
        await pendingMeta.writeAtomically(vaultMetaFile);
      }
      await _deleteFileIfExists(pendingVaultMetaFile);
    }
    await _deleteFileIfExists(File('${pendingVaultMetaFile.path}.tmp'));
  }

  Future<void> _deleteVaultArtifacts() async {
    await _deleteSqliteFiles(vaultFile);
    await _secureDeleteFile(vaultMetaFile);
    await _secureDeleteFile(File('${vaultMetaFile.path}.tmp'));
    await _secureDeleteFile(pendingVaultMetaFile);
    await _secureDeleteFile(File('${pendingVaultMetaFile.path}.tmp'));
  }

  Future<void> _deleteSqliteFiles(File dbFile) async {
    await _secureDeleteFile(dbFile);
    await _secureDeleteFile(File('${dbFile.path}-wal'));
    await _secureDeleteFile(File('${dbFile.path}-shm'));
  }

  Future<void> _secureDeleteFile(File file) async {
    if (!file.existsSync()) {
      return;
    }
    await zeroOverwriteFile(file);
    await _deleteFileIfExists(file);
  }

  Future<void> _deleteFileIfExists(File file) async {
    if (file.existsSync()) {
      try {
        await file.delete();
      } on PathNotFoundException {
        // Already removed concurrently.
      }
    }
  }

  Future<void> _safeCloseDatabase(AppDatabase? database) async {
    if (database == null) return;
    try {
      await database.close();
    } catch (_) {
      // Best-effort cleanup of failed or verification database handle.
    }
  }

  static Future<void> _defaultDatabaseVerifier(AppDatabase db) async {
    try {
      await db.customSelect('SELECT count(*) FROM sqlite_master;').get();
    } on SqliteException {
      throw const InvalidVaultPassphraseException('Incorrect vault passphrase.');
    } on DriftWrappedException catch (error) {
      if (error.cause is SqliteException) {
        throw const InvalidVaultPassphraseException(
          'Incorrect vault passphrase.',
        );
      }
      rethrow;
    }
  }

  static Future<void> _defaultDatabaseRekeyer(
    AppDatabase db,
    String newRawKeyHex,
  ) {
    return db.rekeyEncryptedDatabase(newRawKeyHex);
  }
}
