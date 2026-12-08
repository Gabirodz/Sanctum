import 'dart:async';
import 'dart:io';

import 'package:drift/drift.dart' show DriftWrappedException, InsertMode, Value;
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:native_tavern/core/security/android_security_channel.dart';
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

/// Thrown when opening or verifying the vault fails due to a storage, I/O,
/// disk-full, database-locked, or corruption error rather than an incorrect
/// passphrase (S18 / V-11).
///
/// Storage errors MUST NOT increment the failed-passphrase backoff counter.
class VaultStorageException implements Exception {
  final String message;
  final int? sqliteResultCode;
  final int? sqliteExtendedResultCode;
  final Object? cause;

  const VaultStorageException(
    this.message, {
    this.sqliteResultCode,
    this.sqliteExtendedResultCode,
    this.cause,
  });

  @override
  String toString() => message;
}

/// Thrown when a destructive vault wipe is aborted because Android device
/// credential authentication (PIN/pattern/password/biometric) was cancelled
/// or failed (H7).
class VaultWipeCancelledException implements Exception {
  final String message;

  const VaultWipeCancelledException([
    this.message =
        'Vault wipe cancelled because device authentication was not completed.',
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
/// reset the failure counter or active lockout, and is hardened against
/// wall-clock manipulation using:
/// - an in-process monotonic [Stopwatch] (or injectable monotonic provider),
/// - an optional persisted Android `SystemClock.elapsedRealtime()` anchor
///   (immune to wall-clock jumps across app restarts within the same boot), and
/// - backward wall-clock jump detection with deadline clamping and re-anchoring
///   so clock rollback can neither bypass nor permanently freeze lockout
///   (S18 / V-Missed-2).
class VaultUnlockThrottle {
  static const String failedAttemptsPrefsKey = 'vault_failed_attempts';
  static const String backoffUntilMsPrefsKey = 'vault_backoff_until_ms';
  static const String backoffStartedWallMsPrefsKey =
      'vault_backoff_started_wall_ms';
  static const String backoffStartedRealtimeMsPrefsKey =
      'vault_backoff_started_realtime_ms';
  static const String backoffUntilRealtimeMsPrefsKey =
      'vault_backoff_until_realtime_ms';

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
  final int? Function()? _elapsedRealtimeMsProvider;
  final Future<int?> Function()? _asyncElapsedRealtimeMsProvider;
  final bool _useRealStopwatch;

  final Stopwatch _inProcessStopwatch = Stopwatch();
  Duration? _activeLockDuration;
  Duration? _monotonicLockStart;

  int _memoryFailedAttempts = 0;
  int _memoryBackoffUntilMs = 0;
  int _memoryBackoffStartedWallMs = 0;
  int _memoryBackoffStartedRealtimeMs = 0;
  int _memoryBackoffUntilRealtimeMs = 0;
  int? _lastKnownRealtimeMs;

  VaultUnlockThrottle({
    SharedPreferences? prefs,
    DateTime Function()? nowProvider,
    Duration Function()? monotonicElapsedProvider,
    int? Function()? elapsedRealtimeMsProvider,
    Future<int?> Function()? asyncElapsedRealtimeMsProvider,
  })  : _prefs = prefs,
        _nowProvider = nowProvider ?? DateTime.now,
        _monotonicElapsedProvider = monotonicElapsedProvider,
        _elapsedRealtimeMsProvider = elapsedRealtimeMsProvider,
        _asyncElapsedRealtimeMsProvider = asyncElapsedRealtimeMsProvider ??
            ((!kIsWeb &&
                    Platform.isAndroid &&
                    nowProvider == null &&
                    monotonicElapsedProvider == null &&
                    elapsedRealtimeMsProvider == null)
                ? AndroidSecurityChannel.instance.getElapsedRealtimeMs
                : null),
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

  int get _backoffStartedWallMs {
    final prefs = _prefs;
    if (prefs != null) {
      return prefs.getInt(backoffStartedWallMsPrefsKey) ?? 0;
    }
    return _memoryBackoffStartedWallMs;
  }

  int get _backoffStartedRealtimeMs {
    final prefs = _prefs;
    if (prefs != null) {
      return prefs.getInt(backoffStartedRealtimeMsPrefsKey) ?? 0;
    }
    return _memoryBackoffStartedRealtimeMs;
  }

  int get _backoffUntilRealtimeMs {
    final prefs = _prefs;
    if (prefs != null) {
      return prefs.getInt(backoffUntilRealtimeMsPrefsKey) ?? 0;
    }
    return _memoryBackoffUntilRealtimeMs;
  }

  int? _readCurrentRealtimeMsSync() {
    final syncProvider = _elapsedRealtimeMsProvider;
    if (syncProvider != null) {
      final value = syncProvider();
      if (value != null && value >= 0) {
        _lastKnownRealtimeMs = value;
      }
      return value;
    }
    return _lastKnownRealtimeMs;
  }

  /// Refreshes the cached Android `SystemClock.elapsedRealtime()` reading when
  /// available so synchronous [getRemainingBackoff] checks have an up-to-date
  /// monotonic boot-clock anchor (S18 / V-Missed-2).
  Future<int?> refreshElapsedRealtime() async {
    final syncProvider = _elapsedRealtimeMsProvider;
    if (syncProvider != null) {
      final value = syncProvider();
      if (value != null && value >= 0) {
        _lastKnownRealtimeMs = value;
      }
      return value;
    }
    final asyncProvider = _asyncElapsedRealtimeMsProvider;
    if (asyncProvider == null) {
      return _lastKnownRealtimeMs;
    }
    try {
      final value = await asyncProvider();
      if (value != null && value >= 0) {
        _lastKnownRealtimeMs = value;
      }
      return value;
    } catch (_) {
      return _lastKnownRealtimeMs;
    }
  }

  void _armInProcessMonotonic(Duration duration) {
    if (duration <= Duration.zero) {
      _activeLockDuration = null;
      _monotonicLockStart = null;
      _inProcessStopwatch
        ..stop()
        ..reset();
      return;
    }
    if (_monotonicElapsedProvider != null) {
      _activeLockDuration = duration;
      _monotonicLockStart = _monotonicElapsedProvider();
    } else if (_useRealStopwatch) {
      _activeLockDuration = duration;
      _inProcessStopwatch
        ..reset()
        ..start();
    } else {
      _activeLockDuration = null;
      _monotonicLockStart = null;
    }
  }

  void _reanchorWallClock(int nowMs, Duration remaining) {
    final newUntilMs =
        remaining > Duration.zero ? nowMs + remaining.inMilliseconds : 0;
    _memoryBackoffStartedWallMs = remaining > Duration.zero ? nowMs : 0;
    _memoryBackoffUntilMs = newUntilMs;

    final prefs = _prefs;
    if (prefs != null) {
      if (newUntilMs > 0) {
        unawaited(prefs.setInt(backoffStartedWallMsPrefsKey, nowMs));
        unawaited(prefs.setInt(backoffUntilMsPrefsKey, newUntilMs));
      } else {
        unawaited(prefs.remove(backoffStartedWallMsPrefsKey));
        unawaited(prefs.remove(backoffUntilMsPrefsKey));
      }
    }
  }

  /// Returns the remaining cooldown duration, or [Duration.zero] if unlock
  /// attempts are currently permitted.
  Duration getRemainingBackoff() {
    final attempts = failedAttempts;
    if (attempts < attemptsBeforeBackoff) {
      return Duration.zero;
    }

    final maxForAttempts = backoffForAttempts(attempts);

    // 1. In-process monotonic guard (Stopwatch or injectable monotonic clock).
    var monotonicRemaining = Duration.zero;
    var hasActiveMonotonic = false;
    final lockDuration = _activeLockDuration;
    if (lockDuration != null) {
      final Duration elapsed;
      if (_monotonicElapsedProvider != null && _monotonicLockStart != null) {
        final rawElapsed = _monotonicElapsedProvider() - _monotonicLockStart!;
        elapsed = rawElapsed.isNegative ? Duration.zero : rawElapsed;
        hasActiveMonotonic = true;
      } else if (_useRealStopwatch && _inProcessStopwatch.isRunning) {
        elapsed = _inProcessStopwatch.elapsed;
        hasActiveMonotonic = true;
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

    // 2. Persisted Android elapsedRealtimeMs anchor (survives app restarts
    // within the same device boot and ignores wall-clock tampering).
    Duration? realtimeRemaining;
    final currentRealtimeMs = _readCurrentRealtimeMsSync();
    final untilRealtimeMs = _backoffUntilRealtimeMs;
    final startedRealtimeMs = _backoffStartedRealtimeMs;
    if (currentRealtimeMs != null && untilRealtimeMs > 0) {
      final rebooted =
          startedRealtimeMs > 0 && currentRealtimeMs < startedRealtimeMs;
      if (!rebooted) {
        final diffRealtimeMs = untilRealtimeMs - currentRealtimeMs;
        if (diffRealtimeMs > 0) {
          final clampedMs = diffRealtimeMs > maxForAttempts.inMilliseconds
              ? maxForAttempts.inMilliseconds
              : diffRealtimeMs;
          realtimeRemaining = Duration(milliseconds: clampedMs);
        } else {
          realtimeRemaining = Duration.zero;
        }
      }
    }

    // 3. Persisted wall-clock deadline with backward-jump detection and
    // re-anchoring so clock rollback can neither bypass nor freeze lockout.
    var persistedWallRemaining = Duration.zero;
    final untilMs = _backoffUntilMs;
    final startedWallMs = _backoffStartedWallMs;
    if (untilMs > 0) {
      final nowMs = _nowProvider().millisecondsSinceEpoch;
      final diffMs = untilMs - nowMs;
      final jumpedBackward =
          (startedWallMs > 0 && nowMs < startedWallMs) ||
              diffMs > maxForAttempts.inMilliseconds;
      if (jumpedBackward) {
        // Wall clock rolled backward: clamp and re-anchor using our best
        // monotonic reference (realtime -> active in-process monotonic ->
        // maxForAttempts) so the cooldown still runs cleanly instead of
        // freezing until the wall clock catches up.
        final Duration reanchoredRemaining;
        if (realtimeRemaining != null) {
          reanchoredRemaining = realtimeRemaining;
        } else if (hasActiveMonotonic) {
          reanchoredRemaining = monotonicRemaining;
        } else {
          reanchoredRemaining = maxForAttempts;
          _armInProcessMonotonic(reanchoredRemaining);
        }
        _reanchorWallClock(nowMs, reanchoredRemaining);
        persistedWallRemaining = reanchoredRemaining;
      } else if (diffMs > 0) {
        final clampedMs = diffMs > maxForAttempts.inMilliseconds
            ? maxForAttempts.inMilliseconds
            : diffMs;
        persistedWallRemaining = Duration(milliseconds: clampedMs);
      }
    }

    // When a valid same-boot elapsedRealtime anchor is available, it is the
    // authoritative cross-restart clock (immune to both forward and backward
    // wall-clock manipulation); otherwise fall back to wall clock. Always take
    // the max with the in-process monotonic guard.
    final baseRemaining = realtimeRemaining ?? persistedWallRemaining;
    return baseRemaining >= monotonicRemaining
        ? baseRemaining
        : monotonicRemaining;
  }

  /// Increments the consecutive failure counter and arms the backoff timer if
  /// the failure threshold has been reached.
  Future<Duration> recordFailure() async {
    final nextAttempts = failedAttempts + 1;
    final delay = backoffForAttempts(nextAttempts);
    final nowMs = _nowProvider().millisecondsSinceEpoch;
    final untilMs = delay > Duration.zero ? nowMs + delay.inMilliseconds : 0;
    final realtimeMs =
        delay > Duration.zero ? await refreshElapsedRealtime() : null;
    final untilRealtimeMs = (delay > Duration.zero && realtimeMs != null)
        ? realtimeMs + delay.inMilliseconds
        : 0;

    _memoryFailedAttempts = nextAttempts;
    _memoryBackoffStartedWallMs = delay > Duration.zero ? nowMs : 0;
    _memoryBackoffUntilMs = untilMs;
    _memoryBackoffStartedRealtimeMs =
        (delay > Duration.zero && realtimeMs != null) ? realtimeMs : 0;
    _memoryBackoffUntilRealtimeMs = untilRealtimeMs;

    _armInProcessMonotonic(delay);

    final prefs = _prefs;
    if (prefs != null) {
      await prefs.setInt(failedAttemptsPrefsKey, nextAttempts);
      if (untilMs > 0) {
        await prefs.setInt(backoffStartedWallMsPrefsKey, nowMs);
        await prefs.setInt(backoffUntilMsPrefsKey, untilMs);
      } else {
        await prefs.remove(backoffStartedWallMsPrefsKey);
        await prefs.remove(backoffUntilMsPrefsKey);
      }
      if (untilRealtimeMs > 0 && realtimeMs != null) {
        await prefs.setInt(backoffStartedRealtimeMsPrefsKey, realtimeMs);
        await prefs.setInt(backoffUntilRealtimeMsPrefsKey, untilRealtimeMs);
      } else {
        await prefs.remove(backoffStartedRealtimeMsPrefsKey);
        await prefs.remove(backoffUntilRealtimeMsPrefsKey);
      }
    }

    return delay;
  }

  /// Resets the failure counter and clears any active backoff window.
  Future<void> reset() async {
    _memoryFailedAttempts = 0;
    _memoryBackoffStartedWallMs = 0;
    _memoryBackoffUntilMs = 0;
    _memoryBackoffStartedRealtimeMs = 0;
    _memoryBackoffUntilRealtimeMs = 0;
    _activeLockDuration = null;
    _monotonicLockStart = null;
    _inProcessStopwatch
      ..stop()
      ..reset();

    final prefs = _prefs;
    if (prefs != null) {
      await prefs.remove(failedAttemptsPrefsKey);
      await prefs.remove(backoffStartedWallMsPrefsKey);
      await prefs.remove(backoffUntilMsPrefsKey);
      await prefs.remove(backoffStartedRealtimeMsPrefsKey);
      await prefs.remove(backoffUntilRealtimeMsPrefsKey);
    }
  }
}

/// Thrown when migrating an existing legacy plaintext `database.sqlite` into a
/// new SQLCipher-encrypted vault fails or fails post-export verification (R6).
///
/// The original plaintext database is preserved intact whenever this is thrown.
class VaultMigrationException implements Exception {
  final String message;

  const VaultMigrationException(this.message);

  @override
  String toString() => message;
}

/// Callback that migrates an existing unencrypted SQLite file at
/// [sourcePlaintextFile] into a new SQLCipher-encrypted database at
/// [destinationVaultFile] keyed with [rawKeyHex], returning the source row
/// count for every user table so the caller can verify the opened vault (R6).
typedef PlaintextDatabaseMigrator = Future<Map<String, int>> Function({
  required File sourcePlaintextFile,
  required File destinationVaultFile,
  required String rawKeyHex,
});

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

  /// Returns `true` if [candidate] matches the local vault passphrase, without
  /// touching unlock backoff counters (R24).
  Future<bool> matchesVaultPassphrase(String candidate);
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
  final Future<bool> Function(String candidate)? _onMatchesVaultPassphrase;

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
    Future<bool> Function(String candidate)? onMatchesVaultPassphrase,
  })  : _securityState = initialState,
        _onLockVault = onLockVault,
        _onSetAutoLockTimeout = onSetAutoLockTimeout,
        _onChangePassphrase = onChangePassphrase,
        _onSetFlagSecureEnabled = onSetFlagSecureEnabled,
        _onWipeVault = onWipeVault,
        _onMatchesVaultPassphrase = onMatchesVaultPassphrase;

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

  @override
  Future<bool> matchesVaultPassphrase(String candidate) async {
    final callback = _onMatchesVaultPassphrase;
    if (callback == null) return false;
    return callback(candidate);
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
    'ai_custom_presets',
    'tts_settings',
    'stt_settings',
    'image_gen_settings',
    'translation_settings',
    'vector_storage_settings',
  };

  /// Legacy plaintext `SharedPreferences` key prefixes purged alongside
  /// [legacyPlaintextPrefKeys].
  static const List<String> legacyPlaintextPrefPrefixes = <String>[
    'llm_provider_config_',
    'character_background_',
    'character_voice_',
  ];

  /// Non-secret boot preferences preserved across a local vault wipe.
  static const Set<String> _wipePreservedBootPrefKeys = <String>{
    VaultAutoLockTimeout.prefsKey,
    flagSecurePrefsKey,
  };

  static bool _sqlCipherAndroidLoaded = false;

  final String dataPath;
  final EncryptedDatabaseOpener _databaseOpener;
  final DatabaseVerifier _databaseVerifier;
  final DatabaseRekeyer _databaseRekeyer;
  final PlaintextDatabaseMigrator _plaintextDatabaseMigrator;
  final SharedPreferences? _prefs;
  final VaultDevicePepperStore? _devicePepperStore;
  final bool _requireDevicePepper;
  final int _kdfIterations;
  final VaultUnlockThrottle _unlockThrottle;

  VaultService(
    this.dataPath, {
    EncryptedDatabaseOpener? databaseOpener,
    DatabaseVerifier? databaseVerifier,
    DatabaseRekeyer? databaseRekeyer,
    PlaintextDatabaseMigrator? plaintextDatabaseMigrator,
    SharedPreferences? prefs,
    VaultDevicePepperStore? devicePepperStore,
    bool? requireDevicePepper,
    int kdfIterations = VaultKeyDerivation.defaultIterations,
    DateTime Function()? nowProvider,
    Duration Function()? monotonicElapsedProvider,
    int? Function()? elapsedRealtimeMsProvider,
    Future<int?> Function()? asyncElapsedRealtimeMsProvider,
  })  : _databaseOpener = databaseOpener ?? AppDatabase.encrypted,
        _databaseVerifier = databaseVerifier ?? _defaultDatabaseVerifier,
        _databaseRekeyer = databaseRekeyer ?? _defaultDatabaseRekeyer,
        _plaintextDatabaseMigrator =
            plaintextDatabaseMigrator ?? _defaultPlaintextDatabaseMigrator,
        _prefs = prefs,
        _devicePepperStore = devicePepperStore ??
            (!kIsWeb && Platform.isAndroid
                ? SecureStorageVaultDevicePepperStore()
                : null),
        _requireDevicePepper =
            requireDevicePepper ?? (!kIsWeb && Platform.isAndroid),
        _kdfIterations = kdfIterations,
        _unlockThrottle = VaultUnlockThrottle(
          prefs: prefs,
          nowProvider: nowProvider,
          monotonicElapsedProvider: monotonicElapsedProvider,
          elapsedRealtimeMsProvider: elapsedRealtimeMsProvider,
          asyncElapsedRealtimeMsProvider: asyncElapsedRealtimeMsProvider,
        ) {
    if (_kdfIterations < VaultMetadata.minIterations ||
        _kdfIterations > VaultMetadata.maxIterations) {
      throw ArgumentError.value(
        kdfIterations,
        'kdfIterations',
        'KDF iteration count must be between '
            '${VaultMetadata.minIterations} and ${VaultMetadata.maxIterations}.',
      );
    }
  }

  /// Encrypted SQLCipher database file path.
  File get vaultFile => File(p.join(dataPath, 'vault.sqlite'));

  /// Temporary partial vault database written during legacy plaintext migration
  /// and atomically renamed to [vaultFile] only after verification succeeds (S9).
  File get partialVaultFile => File(p.join(dataPath, 'vault.sqlite.partial'));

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

  /// Returns `true` when an orphaned `vault.sqlite` exists without metadata
  /// AND the original legacy plaintext `database.sqlite` is still intact,
  /// allowing the user to safely retry vault migration without wiping (S9).
  bool canRetryLegacyMigration() {
    return hasOrphanedVaultFile() && hasLegacyPlaintextDatabase();
  }

  /// Returns `true` when any leftover `vault.sqlite.partial` migration files
  /// exist on disk from an interrupted setup (S9).
  bool hasPartialVaultArtifacts() {
    return partialVaultFile.existsSync() ||
        File('${partialVaultFile.path}-wal').existsSync() ||
        File('${partialVaultFile.path}-shm').existsSync();
  }

  /// Removes any leftover `vault.sqlite.partial` artifacts left by an
  /// interrupted migration without touching [vaultFile] or
  /// [legacyPlaintextDbFile] (S9).
  Future<void> cleanupPartialVaultArtifacts() async {
    await _deleteSqliteFiles(partialVaultFile);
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

  /// Eagerly migrates all legacy plaintext settings and secret keys from
  /// [prefs] into [database.globalStates] (insert-if-absent so rows already
  /// present from a migrated database are preserved) before plaintext prefs are
  /// purged (S17 / V-3).
  Future<void> _migratePlaintextPrefsToDatabase(
    AppDatabase database,
    SharedPreferences prefs,
  ) async {
    final candidateKeys = <String>[
      for (final key in prefs.getKeys())
        if (legacyPlaintextPrefKeys.contains(key) ||
            legacyPlaintextPrefPrefixes.any(key.startsWith))
          key,
    ];
    if (candidateKeys.isEmpty) {
      return;
    }

    final existingRows = await (database.select(database.globalStates)
          ..where((t) => t.key.isIn(candidateKeys)))
        .get();
    final existingKeys = <String>{for (final row in existingRows) row.key};
    final now = DateTime.now();

    for (final key in candidateKeys) {
      if (existingKeys.contains(key)) {
        continue;
      }
      final raw = prefs.get(key);
      if (raw is! String) {
        continue;
      }
      await database.into(database.globalStates).insert(
            GlobalStatesCompanion(
              key: Value(key),
              value: Value(raw),
              updatedAt: Value(now),
            ),
            mode: InsertMode.insertOrIgnore,
          );
    }
  }

  /// Retries vault setup/migration from an orphaned state when an intact
  /// legacy plaintext `database.sqlite` still exists on disk (S9).
  ///
  /// Verifies that `database.sqlite` exists and is non-empty before migrating
  /// into `vault.sqlite.partial`, checking row counts, and atomically
  /// replacing the orphaned `vault.sqlite` only after verification succeeds.
  Future<AppDatabase> retryLegacyMigration(
    String passphrase, {
    bool deleteLegacyPlaintext = true,
    SharedPreferences? prefs,
  }) async {
    if (!canRetryLegacyMigration()) {
      throw StateError(
        'Cannot retry legacy migration unless an orphaned vault.sqlite and an '
        'intact legacy database.sqlite both exist.',
      );
    }
    final stat = legacyPlaintextDbFile.statSync();
    if (stat.type != FileSystemEntityType.file || stat.size <= 0) {
      throw const VaultMigrationException(
        'Legacy database.sqlite is empty or unreadable; refusing to overwrite '
        'orphaned vault.sqlite.',
      );
    }
    return createVault(
      passphrase,
      migrateLegacyPlaintext: true,
      deleteLegacyPlaintext: deleteLegacyPlaintext,
      prefs: prefs,
      allowOverwriteOrphan: true,
    );
  }

  /// Creates and opens a SQLCipher-encrypted vault protected by [passphrase],
  /// persisting its non-secret salt/KDF parameters atomically to [vaultMetaFile].
  ///
  /// When a legacy unencrypted `database.sqlite` exists and
  /// [migrateLegacyPlaintext] is `true` (default, R6 / S9):
  /// 1. Exports `database.sqlite` into a staging file `vault.sqlite.partial`
  ///    via `ATTACH ... KEY` + `sqlcipher_export`.
  /// 2. Opens `vault.sqlite.partial`, verifies decryption and per-table row
  ///    counts against the source plaintext database, checkpoints WAL, and
  ///    closes the verification handle.
  /// 3. Atomically renames `vault.sqlite.partial` -> `vault.sqlite` and opens
  ///    the final encrypted database.
  /// 4. Eagerly migrates legacy plaintext `SharedPreferences` settings/secrets
  ///    into `global_states` (S17 / V-3).
  /// 5. Persists `vault_meta.json` atomically (commit point).
  /// 6. Runs best-effort post-commit cleanup of `database.sqlite` and plaintext
  ///    prefs OUTSIDE rollback scope so cleanup errors can never delete a
  ///    committed vault (S10).
  ///
  /// Refuses to overwrite an already-committed vault (throws [StateError],
  /// S17 / V-12) or an orphaned `vault.sqlite` (throws [OrphanedVaultException]
  /// unless [allowOverwriteOrphan] is explicitly `true`).
  ///
  /// On Android (or when `requireDevicePepper` is `true`), reads back and
  /// verifies the hardware-keystore device pepper after creation and fails
  /// closed with [VaultKeystoreUnavailableException] if unavailable (R7).
  Future<AppDatabase> createVault(
    String passphrase, {
    bool migrateLegacyPlaintext = true,
    bool deleteLegacyPlaintext = true,
    SharedPreferences? prefs,
    bool allowOverwriteOrphan = false,
  }) async {
    final validationError = VaultKeyDerivation.validatePassphrase(passphrase);
    if (validationError != null) {
      throw ArgumentError(validationError);
    }

    // S17 / V-12: Never delete or overwrite an already-committed vault on a
    // retry after a post-create error.
    if (hasExistingVault()) {
      throw StateError(
        'An encrypted vault already exists at $dataPath. '
        'Unlock the existing vault or wipe it explicitly before creating a new one.',
      );
    }

    if (hasOrphanedVaultFile() && !allowOverwriteOrphan) {
      throw const OrphanedVaultException();
    }

    await Directory(dataPath).create(recursive: true);

    final shouldMigrateLegacy =
        migrateLegacyPlaintext && hasLegacyPlaintextDatabase();

    // Acquire and read-back-verify the device keystore pepper BEFORE touching
    // any database files (R7).
    final pepperResult = await _acquireAndVerifyDevicePepper();
    final pepper = pepperResult.pepper;
    final keystoreBound = pepperResult.keystoreBound;
    final createdFreshPepper = pepperResult.createdFreshPepper;

    // Clean up any stale partial migration files before creating. When not
    // migrating via `.partial`, also clear any explicitly-confirmed orphan
    // artifacts. NEVER delete legacyPlaintextDbFile before commit!
    await cleanupPartialVaultArtifacts();
    if (!shouldMigrateLegacy) {
      await _deleteVaultArtifacts();
    } else {
      await _secureDeleteFile(File('${vaultMetaFile.path}.tmp'));
      await _secureDeleteFile(pendingVaultMetaFile);
      await _secureDeleteFile(File('${pendingVaultMetaFile.path}.tmp'));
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
    } catch (_) {
      if (createdFreshPepper && _devicePepperStore != null) {
        try {
          await _devicePepperStore.deletePepper();
        } catch (_) {}
      }
      rethrow;
    } finally {
      if (pepper != null) {
        VaultKeyDerivation.zeroFill(pepper);
      }
    }

    final effectivePrefs = prefs ?? _prefs;
    AppDatabase? database;
    var committed = false;
    var touchedVaultFile = !shouldMigrateLegacy;
    var prefsMigratedOk = true;

    try {
      if (shouldMigrateLegacy) {
        final Map<String, int> expectedTableCounts;
        try {
          expectedTableCounts = await _plaintextDatabaseMigrator(
            sourcePlaintextFile: legacyPlaintextDbFile,
            destinationVaultFile: partialVaultFile,
            rawKeyHex: rawKeyHex,
          );
        } on VaultMigrationException {
          rethrow;
        } catch (error) {
          throw VaultMigrationException(
            'Failed to migrate existing database.sqlite into encrypted vault '
            '(your original database was preserved): $error',
          );
        }

        // Open and verify the staged `.partial` file BEFORE touching vault.sqlite
        // so a kill mid-migration never produces an orphaned vault.sqlite (S9).
        AppDatabase? verificationDb;
        try {
          verificationDb = _databaseOpener(partialVaultFile, rawKeyHex);
          await _databaseVerifier(verificationDb);
          await _verifyMigratedTableCounts(verificationDb, expectedTableCounts);
          try {
            await verificationDb.checkpointWal();
          } catch (_) {
            // Best-effort WAL flush (ignored for in-memory test databases).
          }
        } finally {
          await _safeCloseDatabase(verificationDb);
        }

        await _deleteFileIfExists(File('${partialVaultFile.path}-wal'));
        await _deleteFileIfExists(File('${partialVaultFile.path}-shm'));

        // Promote verified `vault.sqlite.partial` -> `vault.sqlite`.
        touchedVaultFile = true;
        if (allowOverwriteOrphan && vaultFile.existsSync()) {
          await _deleteSqliteFiles(vaultFile);
        } else {
          await _deleteFileIfExists(File('${vaultFile.path}-wal'));
          await _deleteFileIfExists(File('${vaultFile.path}-shm'));
        }
        await _promotePartialVaultFile();

        database = _databaseOpener(vaultFile, rawKeyHex);
        await _databaseVerifier(database);
      } else {
        database = _databaseOpener(vaultFile, rawKeyHex);
        await _databaseVerifier(database);
      }

      // S17 / V-3: Eagerly migrate all legacy plaintext SharedPreferences
      // settings/secrets into SQLCipher `global_states` BEFORE committing and
      // purging plaintext prefs so non-LLM keys, themes, and presets are never
      // lost before lazy notifier migration.
      if (effectivePrefs != null) {
        try {
          await _migratePlaintextPrefsToDatabase(database, effectivePrefs);
        } catch (error) {
          prefsMigratedOk = false;
          if (kDebugMode) {
            debugPrint('[VaultService] Eager prefs migration skipped: $error');
          }
        }
      }

      // COMMIT POINT: once vault_meta.json is written atomically, the vault is
      // committed and MUST NEVER be rolled back or deleted by post-commit errors.
      await metadata.writeAtomically(vaultMetaFile);
      committed = true;
    } catch (_) {
      if (!committed) {
        await _safeCloseDatabase(database);
        if (touchedVaultFile) {
          await _deleteVaultArtifacts();
        } else {
          await cleanupPartialVaultArtifacts();
          await _secureDeleteFile(File('${vaultMetaFile.path}.tmp'));
          await _secureDeleteFile(pendingVaultMetaFile);
          await _secureDeleteFile(File('${pendingVaultMetaFile.path}.tmp'));
        }
        if (createdFreshPepper && _devicePepperStore != null) {
          try {
            await _devicePepperStore.deletePepper();
          } catch (_) {}
        }
      }
      rethrow;
    }

    // S10: Post-commit cleanup runs strictly OUTSIDE the rollback try/catch as
    // best-effort operations so a cleanup error can never roll back or delete
    // the committed vault or device pepper.
    try {
      await _unlockThrottle.reset();
    } catch (error) {
      if (kDebugMode) {
        debugPrint('[VaultService] Post-commit throttle reset failed: $error');
      }
    }

    if (shouldMigrateLegacy || deleteLegacyPlaintext) {
      try {
        await _deleteSqliteFiles(legacyPlaintextDbFile);
      } catch (error) {
        if (kDebugMode) {
          debugPrint(
            '[VaultService] Post-commit legacy DB cleanup failed: $error',
          );
        }
      }
      if (effectivePrefs != null && prefsMigratedOk) {
        try {
          await purgePlaintextPrefs(effectivePrefs);
        } catch (error) {
          if (kDebugMode) {
            debugPrint(
              '[VaultService] Post-commit prefs purge failed: $error',
            );
          }
        }
      }
    }

    return database;
  }

  /// Unlocks and verifies the existing SQLCipher-encrypted vault using
  /// [passphrase].
  ///
  /// Enforces exponential backoff before running PBKDF2, recovers cleanly from
  /// an interrupted atomic rekey via [pendingVaultMetaFile], fails closed with
  /// [VaultKeystoreUnavailableException] if a keystore-bound vault's device
  /// secret is missing, distinguishes storage/I/O errors
  /// ([VaultStorageException]) from wrong passphrases
  /// ([InvalidVaultPassphraseException]), cleans up leftover plaintext
  /// `database.sqlite` best-effort (S18 / V-2), and runs post-unlock KDF/pepper
  /// upgrades best-effort without leaking database handles (S17 / V-5).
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

    await _unlockThrottle.refreshElapsedRealtime();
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
        return await _finalizeUnlockedDatabase(
          database: database,
          passphrase: passphrase,
          activeMetadata: currentMetadata,
          promotePendingMeta: false,
          deleteStalePendingMeta: true,
        );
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
          return await _finalizeUnlockedDatabase(
            database: database,
            passphrase: passphrase,
            activeMetadata: pendingMetadata,
            promotePendingMeta: true,
            deleteStalePendingMeta: false,
          );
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
      return await _finalizeUnlockedDatabase(
        database: database,
        passphrase: passphrase,
        activeMetadata: pendingMetadata,
        promotePendingMeta: true,
        deleteStalePendingMeta: false,
      );
    } on InvalidVaultPassphraseException {
      await _unlockThrottle.recordFailure();
      rethrow;
    }
  }

  Future<AppDatabase> _finalizeUnlockedDatabase({
    required AppDatabase database,
    required String passphrase,
    required VaultMetadata activeMetadata,
    required bool promotePendingMeta,
    required bool deleteStalePendingMeta,
  }) async {
    try {
      if (promotePendingMeta) {
        await _promotePendingMetadataFile();
      } else if (deleteStalePendingMeta && pendingVaultMetaFile.existsSync()) {
        await _deleteFileIfExists(pendingVaultMetaFile);
      }

      try {
        await _unlockThrottle.reset();
      } catch (error) {
        if (kDebugMode) {
          debugPrint('[VaultService] Post-unlock throttle reset failed: $error');
        }
      }

      // S18 / V-2: Best-effort cleanup of leftover legacy plaintext
      // database.sqlite if the app was killed after commit and before cleanup.
      if (legacyPlaintextDbFile.existsSync() ||
          File('${legacyPlaintextDbFile.path}-wal').existsSync() ||
          File('${legacyPlaintextDbFile.path}-shm').existsSync()) {
        try {
          await _deleteSqliteFiles(legacyPlaintextDbFile);
        } catch (error) {
          if (kDebugMode) {
            debugPrint(
              '[VaultService] Best-effort legacy DB cleanup on unlock failed: $error',
            );
          }
        }
      }

      // S17 / V-5: Best-effort post-unlock KDF / keystore pepper upgrade.
      // A failed upgrade MUST NEVER throw, lock out a valid passphrase, or
      // leak the open database handle.
      try {
        await _upgradeVaultIfNeeded(
          openDatabase: database,
          passphrase: passphrase,
          activeMetadata: activeMetadata,
        );
      } catch (error) {
        if (kDebugMode) {
          debugPrint(
            '[VaultService] Best-effort post-unlock vault upgrade failed: $error',
          );
        }
      }

      return database;
    } catch (_) {
      await _safeCloseDatabase(database);
      rethrow;
    }
  }

  /// Returns `true` if [candidate] decrypts the current encrypted vault on
  /// disk, without updating unlock backoff counters or leaving a database
  /// handle open (R24: used to warn when an encrypted backup reuses the local
  /// vault passphrase).
  Future<bool> matchesCurrentPassphrase(String candidate) async {
    if (candidate.isEmpty || !vaultFile.existsSync()) {
      return false;
    }
    VaultMetadata? metadata;
    try {
      metadata = await VaultMetadata.readFromFile(vaultMetaFile) ??
          await VaultMetadata.readFromFile(pendingVaultMetaFile);
    } catch (_) {
      return false;
    }
    if (metadata == null) {
      return false;
    }
    AppDatabase? probeDb;
    try {
      probeDb = await _openAndVerifyWithMetadata(
        passphrase: candidate,
        metadata: metadata,
      );
      return true;
    } catch (_) {
      return false;
    } finally {
      if (probeDb != null) {
        await _safeCloseDatabase(probeDb);
      }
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

    // UC2-6: Enforce the same persisted unlock throttle on Change Passphrase
    // so an attacker with temporary access to an unlocked device cannot
    // brute-force the current passphrase without backoff.
    await _unlockThrottle.refreshElapsedRealtime();
    final remainingBackoff = getRemainingBackoff();
    if (remainingBackoff > Duration.zero) {
      throw VaultLockedOutException(
        remaining: remainingBackoff,
        failedAttempts: _unlockThrottle.failedAttempts,
      );
    }

    if (currentPassphrase.isEmpty) {
      await _unlockThrottle.recordFailure();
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
        await _unlockThrottle.recordFailure();
        throw const InvalidVaultPassphraseException(
          'Current vault passphrase is incorrect.',
        );
      } on VaultStorageException {
        rethrow;
      } on SqliteException catch (error) {
        if (isWrongPassphraseSqliteError(error)) {
          await _unlockThrottle.recordFailure();
          throw const InvalidVaultPassphraseException(
            'Current vault passphrase is incorrect.',
          );
        }
        throw _toVaultStorageException(error);
      } on DriftWrappedException catch (error) {
        final cause = error.cause;
        if (cause is SqliteException) {
          if (isWrongPassphraseSqliteError(cause)) {
            await _unlockThrottle.recordFailure();
            throw const InvalidVaultPassphraseException(
              'Current vault passphrase is incorrect.',
            );
          }
          throw _toVaultStorageException(cause);
        }
        if (cause is FileSystemException) {
          throw VaultStorageException(
            'Vault storage error: ${cause.message}',
            cause: cause,
          );
        }
        rethrow;
      } on FileSystemException catch (error) {
        throw VaultStorageException(
          'Vault storage error: ${error.message}',
          cause: error,
        );
      } finally {
        await _safeCloseDatabase(verificationDb);
      }
      try {
        await _unlockThrottle.reset();
      } catch (_) {}

      // R16: Upgrade keystore binding during rekey whenever a device pepper
      // store is available (instead of leaving legacy vaults permanently unbound).
      Uint8List? targetPepper;
      var targetKeystoreBound = existingMetadata.keystoreBound;
      var createdFreshTargetPepper = false;
      if (existingMetadata.keystoreBound) {
        targetPepper = pepper;
      } else if (_devicePepperStore != null) {
        final acquired = await _acquireAndVerifyDevicePepper();
        targetPepper = acquired.pepper;
        targetKeystoreBound = acquired.keystoreBound;
        createdFreshTargetPepper = acquired.createdFreshPepper;
      }

      try {
        final newMetadata = VaultMetadata.create(
          iterations: _kdfIterations,
          keystoreBound: targetKeystoreBound,
        ).copyWith(createdAt: existingMetadata.createdAt);

        final newKeyHex = await VaultKeyDerivation.deriveRawKeyHexAsync(
          passphrase: newPassphrase,
          salt: newMetadata.saltBytes,
          iterations: newMetadata.iterations,
          devicePepper: targetPepper,
        );

        // Persist pending metadata BEFORE mutating the SQLCipher key so a crash
        // after PRAGMA rekey can still recover cleanly on the next unlock.
        await newMetadata.writeAtomically(pendingVaultMetaFile);

        try {
          await _databaseRekeyer(openDatabase, newKeyHex);
        } catch (_) {
          await _deleteFileIfExists(pendingVaultMetaFile);
          await _deleteFileIfExists(File('${pendingVaultMetaFile.path}.tmp'));
          if (createdFreshTargetPepper && _devicePepperStore != null) {
            await _devicePepperStore.deletePepper();
          }
          rethrow;
        }

        try {
          await openDatabase.checkpointWal();
        } catch (_) {
          // Best-effort WAL flush (ignored for in-memory test databases).
        }

        await _promotePendingMetadataFile();
      } finally {
        if (targetPepper != null && !identical(targetPepper, pepper)) {
          VaultKeyDerivation.zeroFill(targetPepper);
        }
      }
    } finally {
      if (pepper != null) {
        VaultKeyDerivation.zeroFill(pepper);
      }
    }
  }

  /// Transparently upgrades an already-unlocked vault to current KDF
  /// iterations and device keystore pepper binding (R16).
  Future<void> _upgradeVaultIfNeeded({
    required AppDatabase openDatabase,
    required String passphrase,
    required VaultMetadata activeMetadata,
  }) async {
    final needsIterationUpgrade = activeMetadata.iterations < _kdfIterations;
    final needsPepperBinding =
        !activeMetadata.keystoreBound && _devicePepperStore != null;
    if (!needsIterationUpgrade && !needsPepperBinding) {
      return;
    }

    Uint8List? targetPepper;
    var targetKeystoreBound = activeMetadata.keystoreBound;
    var createdFreshPepper = false;
    if (activeMetadata.keystoreBound) {
      targetPepper = await _readRequiredPepperIfBound(activeMetadata);
    } else if (_devicePepperStore != null) {
      final acquired = await _acquireAndVerifyDevicePepper();
      targetPepper = acquired.pepper;
      targetKeystoreBound = acquired.keystoreBound;
      createdFreshPepper = acquired.createdFreshPepper;
    }

    try {
      final upgradedMetadata = VaultMetadata.create(
        iterations: _kdfIterations,
        keystoreBound: targetKeystoreBound,
      ).copyWith(createdAt: activeMetadata.createdAt);

      final upgradedKeyHex = await VaultKeyDerivation.deriveRawKeyHexAsync(
        passphrase: passphrase,
        salt: upgradedMetadata.saltBytes,
        iterations: upgradedMetadata.iterations,
        devicePepper: targetPepper,
      );

      await upgradedMetadata.writeAtomically(pendingVaultMetaFile);
      try {
        await _databaseRekeyer(openDatabase, upgradedKeyHex);
      } catch (_) {
        await _deleteFileIfExists(pendingVaultMetaFile);
        await _deleteFileIfExists(File('${pendingVaultMetaFile.path}.tmp'));
        if (createdFreshPepper && _devicePepperStore != null) {
          await _devicePepperStore.deletePepper();
        }
        rethrow;
      }

      try {
        await openDatabase.checkpointWal();
      } catch (_) {
        // Best-effort WAL flush.
      }

      await _promotePendingMetadataFile();
    } finally {
      if (targetPepper != null) {
        VaultKeyDerivation.zeroFill(targetPepper);
      }
    }
  }

  /// Permanently deletes the encrypted vault, legacy plaintext database, ALL
  /// app data subdirectories under [dataPath] (media, avatars, backgrounds,
  /// Live2D, audit logs, MCP settings, caches, backups), sibling `chat_images/`
  /// if present, optional [supportDir] (RPG drafts), [tempDir] (exports,
  /// TTS/STT audio), [cacheDir] (image/export caches), external secrets/caches
  /// via [onClearExternalSecretsAndCaches], device keystore pepper, unlock
  /// throttle, and non-boot `SharedPreferences` keys (R17 / R18 / S19).
  Future<void> wipeVault({
    SharedPreferences? prefs,
    Directory? documentsDirectory,
    Directory? supportDir,
    Directory? tempDir,
    Directory? cacheDir,
    Future<void> Function()? onClearExternalSecretsAndCaches,
  }) async {
    try {
      await _deleteVaultArtifacts();
    } catch (_) {}
    try {
      await _deleteSqliteFiles(legacyPlaintextDbFile);
    } catch (_) {}

    // Delete all remaining files and directories inside dataPath (media,
    // audit logs, MCP settings, local backups, caches, Live2D models, etc.).
    await _clearDirectoryContents(Directory(dataPath));

    // Delete sibling chat_images/ directory under documentsDirectory if present.
    final resolvedDocsDir = documentsDirectory ??
        (p.basename(dataPath) == 'NativeTavern'
            ? Directory(p.dirname(dataPath))
            : null);
    if (resolvedDocsDir != null) {
      try {
        final chatImagesDir =
            Directory(p.join(resolvedDocsDir.path, 'chat_images'));
        if (chatImagesDir.existsSync()) {
          await _secureDeleteDirectory(chatImagesDir);
        }
      } catch (_) {}
    }

    // S19: Delete contents of support, temp, and cache directories (RPG drafts,
    // temporary exports, TTS/STT audio, image/export caches), best-effort per
    // target so one failure never skips the rest.
    await _clearDirectoryContents(supportDir);
    await _clearDirectoryContents(tempDir);
    await _clearDirectoryContents(cacheDir);

    if (onClearExternalSecretsAndCaches != null) {
      try {
        await onClearExternalSecretsAndCaches();
      } catch (error) {
        if (kDebugMode) {
          debugPrint(
            '[VaultService] External secret/cache cleanup failed during wipe: $error',
          );
        }
      }
    }

    if (_devicePepperStore != null) {
      try {
        await _devicePepperStore.deletePepper();
      } catch (_) {}
    }
    try {
      await _unlockThrottle.reset();
    } catch (_) {}

    final effectivePrefs = prefs ?? _prefs;
    if (effectivePrefs != null) {
      try {
        await purgePlaintextPrefs(effectivePrefs);
      } catch (_) {}
      // Clear all remaining non-boot user preferences so no settings, recent
      // IDs, LAN opt-ins, or legacy state survive a full wipe.
      for (final key in effectivePrefs.getKeys().toList()) {
        if (!_wipePreservedBootPrefKeys.contains(key)) {
          try {
            await effectivePrefs.remove(key);
          } catch (_) {}
        }
      }
    }
  }

  Future<void> _clearDirectoryContents(Directory? dir) async {
    if (dir == null || !dir.existsSync()) return;
    // Safety guard: never wipe the shared host OS system temp root itself.
    try {
      if (p.equals(
        p.canonicalize(dir.path),
        p.canonicalize(Directory.systemTemp.path),
      )) {
        return;
      }
    } catch (_) {}

    try {
      await for (final entity in dir.list(followLinks: false)) {
        try {
          if (entity is File) {
            await _secureDeleteFile(entity);
          } else if (entity is Directory) {
            await _secureDeleteDirectory(entity);
          } else {
            await entity.delete();
          }
        } catch (_) {
          // Best-effort full sweep so one locked file never halts wiping others.
        }
      }
    } catch (_) {
      // Directory may have been removed concurrently or be unreadable.
    }
  }

  Future<void> _secureDeleteDirectory(Directory dir) async {
    if (!dir.existsSync()) return;
    try {
      await for (final entity in dir.list(recursive: false, followLinks: false)) {
        if (entity is File) {
          final lower = entity.path.toLowerCase();
          if (lower.endsWith('.sqlite') ||
              lower.endsWith('.sqlite-wal') ||
              lower.endsWith('.sqlite-shm') ||
              lower.endsWith('.json') ||
              lower.endsWith('.jsonl') ||
              lower.endsWith('.db')) {
            await _secureDeleteFile(entity);
          } else {
            await _deleteFileIfExists(entity);
          }
        } else if (entity is Directory) {
          await _secureDeleteDirectory(entity);
        } else {
          await entity.delete();
        }
      }
      await dir.delete(recursive: true);
    } catch (_) {
      try {
        if (dir.existsSync()) {
          await dir.delete(recursive: true);
        }
      } catch (_) {}
    }
  }

  Future<({Uint8List? pepper, bool keystoreBound, bool createdFreshPepper})>
      _acquireAndVerifyDevicePepper() async {
    final pepperStore = _devicePepperStore;
    if (pepperStore == null) {
      if (_requireDevicePepper) {
        throw const VaultKeystoreUnavailableException(
          'Android Keystore storage is unavailable. Refusing to create a vault '
          'without device keystore protection.',
        );
      }
      return (pepper: null, keystoreBound: false, createdFreshPepper: false);
    }

    Uint8List? pepper;
    var createdFresh = false;
    try {
      final existing = await pepperStore.readPepper();
      if (existing != null && existing.isNotEmpty) {
        pepper = existing;
      } else {
        final generated = await pepperStore.getOrCreatePepper();
        if (generated.isNotEmpty) {
          pepper = generated;
          createdFresh = true;
        }
      }
    } on PlatformException {
      throw const VaultKeystoreUnavailableException(
        'Android Keystore failed while initializing the device secret.',
      );
    }

    if (pepper == null || pepper.isEmpty) {
      if (_requireDevicePepper) {
        throw const VaultKeystoreUnavailableException(
          'Device keystore returned an empty secret. Refusing to create an '
          'unbound vault on Android.',
        );
      }
      return (pepper: null, keystoreBound: false, createdFreshPepper: false);
    }

    // R7: Always read the pepper back from secure storage and verify equality!
    Uint8List? readBack;
    try {
      readBack = await pepperStore.readPepper();
    } on PlatformException {
      readBack = null;
    }
    final matches = readBack != null &&
        readBack.length == pepper.length &&
        _constantTimeEquals(readBack, pepper);
    if (readBack != null) {
      VaultKeyDerivation.zeroFill(readBack);
    }
    if (!matches) {
      VaultKeyDerivation.zeroFill(pepper);
      if (createdFresh) {
        await pepperStore.deletePepper();
      }
      throw const VaultKeystoreUnavailableException(
        'Device keystore secret failed read-back verification. Refusing to '
        'create vault to prevent unrecoverable lockout.',
      );
    }

    return (
      pepper: pepper,
      keystoreBound: true,
      createdFreshPepper: createdFresh,
    );
  }

  static bool _constantTimeEquals(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  Future<void> _verifyMigratedTableCounts(
    AppDatabase migratedDb,
    Map<String, int> expectedCounts,
  ) async {
    for (final entry in expectedCounts.entries) {
      final escapedTable = entry.key.replaceAll('"', '""');
      final List<dynamic> rows;
      try {
        rows = await migratedDb
            .customSelect('SELECT COUNT(*) AS row_count FROM "$escapedTable";')
            .get();
      } catch (error) {
        throw VaultMigrationException(
          'Migrated vault is missing or cannot query table "${entry.key}": $error',
        );
      }
      final actualCount = rows.isEmpty ? -1 : rows.first.read<int>('row_count');
      if (actualCount != entry.value) {
        throw VaultMigrationException(
          'Migration row count mismatch for table "${entry.key}": '
          'expected ${entry.value}, found $actualCount.',
        );
      }
    }
  }

  static Future<Map<String, int>> _defaultPlaintextDatabaseMigrator({
    required File sourcePlaintextFile,
    required File destinationVaultFile,
    required String rawKeyHex,
  }) async {
    if (!AppDatabase.isValidRawKeyHex(rawKeyHex)) {
      throw ArgumentError('Invalid 64-character hex encryption key.');
    }
    if (!sourcePlaintextFile.existsSync()) {
      throw const VaultMigrationException(
        'Legacy plaintext database file does not exist.',
      );
    }

    await destinationVaultFile.parent.create(recursive: true);
    final sourceDb = sqlite3.open(sourcePlaintextFile.path);
    try {
      final cipherRows = sourceDb.select('PRAGMA cipher_version;');
      final cipherVersion =
          cipherRows.isNotEmpty && cipherRows.first.values.isNotEmpty
              ? cipherRows.first.values.first?.toString().trim() ?? ''
              : '';
      if (cipherVersion.isEmpty) {
        throw const VaultMigrationException(
          'SQLCipher is not active; cannot export plaintext database into an '
          'encrypted vault.',
        );
      }

      // Checkpoint WAL on source DB so every committed row is visible.
      try {
        sourceDb.execute('PRAGMA wal_checkpoint(TRUNCATE);');
      } catch (_) {
        // Non-WAL databases ignore checkpoint.
      }

      final tableRows = sourceDb.select(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
        "ORDER BY name;",
      );
      final expectedCounts = <String, int>{};
      for (final row in tableRows) {
        final tableName = row.values.first?.toString() ?? '';
        if (tableName.isEmpty) continue;
        final escaped = tableName.replaceAll('"', '""');
        final countRow =
            sourceDb.select('SELECT COUNT(*) FROM "$escaped";').first;
        expectedCounts[tableName] = (countRow.values.first as int?) ?? 0;
      }

      final escapedDest = destinationVaultFile.path.replaceAll("'", "''");
      sourceDb.execute(
        "ATTACH DATABASE '$escapedDest' AS encrypted KEY \"x'$rawKeyHex'\";",
      );
      try {
        sourceDb.execute('PRAGMA encrypted.cipher_compatibility = 4;');
        sourceDb.select("SELECT sqlcipher_export('encrypted');");
      } finally {
        try {
          sourceDb.execute('DETACH DATABASE encrypted;');
        } catch (_) {}
      }

      return expectedCounts;
    } finally {
      sourceDb.dispose();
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

  static final RegExp _rawKeyRedactionPattern =
      RegExp(r"x'[0-9a-fA-F]{32,}'", caseSensitive: false);

  /// Returns `true` ONLY when [error] represents a SQLCipher wrong-key /
  /// passphrase failure (`SQLITE_NOTADB` = 26, or explicit wrong-key / HMAC
  /// verification failure text). Storage, I/O, busy/locked, disk-full, and
  /// corruption errors return `false` so they are surfaced as
  /// [VaultStorageException] without incrementing the unlock throttle
  /// (S18 / V-11).
  @visibleForTesting
  static bool isWrongPassphraseSqliteError(SqliteException error) {
    if (error.extendedResultCode == 26 || error.resultCode == 26) {
      return true;
    }
    final combined =
        '${error.message} ${error.explanation ?? ''}'.toLowerCase();
    return combined.contains('file is not a database') ||
        combined.contains('not a database') ||
        combined.contains('hmac check failed') ||
        combined.contains('wrong passphrase') ||
        combined.contains('file is encrypted');
  }

  static VaultStorageException _toVaultStorageException(
    SqliteException error,
  ) {
    final code = error.resultCode;
    final sanitizedDetail = error.message
        .replaceAll(_rawKeyRedactionPattern, "x'[REDACTED]'")
        .trim();
    final String friendlyPrefix;
    switch (code) {
      case 5: // SQLITE_BUSY
      case 6: // SQLITE_LOCKED
        friendlyPrefix = 'Vault database is temporarily busy or locked';
        break;
      case 10: // SQLITE_IOERR
        friendlyPrefix = 'Vault storage I/O error';
        break;
      case 11: // SQLITE_CORRUPT
        friendlyPrefix = 'Vault database appears corrupted';
        break;
      case 13: // SQLITE_FULL
        friendlyPrefix = 'Device storage is full; cannot open vault';
        break;
      case 14: // SQLITE_CANTOPEN
        friendlyPrefix = 'Unable to open vault database file';
        break;
      default:
        friendlyPrefix = 'Vault storage error (SQLite code $code)';
    }
    final message = sanitizedDetail.isNotEmpty
        ? '$friendlyPrefix: $sanitizedDetail'
        : '$friendlyPrefix.';
    return VaultStorageException(
      message,
      sqliteResultCode: error.resultCode,
      sqliteExtendedResultCode: error.extendedResultCode,
      cause: error,
    );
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
    } on VaultStorageException {
      await _safeCloseDatabase(database);
      rethrow;
    } on SqliteException catch (error) {
      await _safeCloseDatabase(database);
      if (isWrongPassphraseSqliteError(error)) {
        throw const InvalidVaultPassphraseException(
          'Incorrect vault passphrase.',
        );
      }
      throw _toVaultStorageException(error);
    } on DriftWrappedException catch (error) {
      await _safeCloseDatabase(database);
      final cause = error.cause;
      if (cause is SqliteException) {
        if (isWrongPassphraseSqliteError(cause)) {
          throw const InvalidVaultPassphraseException(
            'Incorrect vault passphrase.',
          );
        }
        throw _toVaultStorageException(cause);
      }
      if (cause is FileSystemException) {
        throw VaultStorageException(
          'Vault storage error: ${cause.message}',
          cause: cause,
        );
      }
      rethrow;
    } on FileSystemException catch (error) {
      await _safeCloseDatabase(database);
      throw VaultStorageException(
        'Vault storage error: ${error.message}',
        cause: error,
      );
    } catch (_) {
      await _safeCloseDatabase(database);
      rethrow;
    }
  }

  Future<void> _promotePartialVaultFile() async {
    if (!partialVaultFile.existsSync()) {
      return;
    }
    try {
      await partialVaultFile.rename(vaultFile.path);
    } on FileSystemException {
      // Fallback for platforms where rename refuses to overwrite an existing
      // target file.
      await _deleteFileIfExists(vaultFile);
      await partialVaultFile.rename(vaultFile.path);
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
    await _deleteSqliteFiles(partialVaultFile);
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
    } on SqliteException catch (error) {
      if (isWrongPassphraseSqliteError(error)) {
        throw const InvalidVaultPassphraseException(
          'Incorrect vault passphrase.',
        );
      }
      throw _toVaultStorageException(error);
    } on DriftWrappedException catch (error) {
      final cause = error.cause;
      if (cause is SqliteException) {
        if (isWrongPassphraseSqliteError(cause)) {
          throw const InvalidVaultPassphraseException(
            'Incorrect vault passphrase.',
          );
        }
        throw _toVaultStorageException(cause);
      }
      if (cause is FileSystemException) {
        throw VaultStorageException(
          'Vault storage error: ${cause.message}',
          cause: cause,
        );
      }
      rethrow;
    } on FileSystemException catch (error) {
      throw VaultStorageException(
        'Vault storage error: ${error.message}',
        cause: error,
      );
    }
  }

  static Future<void> _defaultDatabaseRekeyer(
    AppDatabase db,
    String newRawKeyHex,
  ) {
    return db.rekeyEncryptedDatabase(newRawKeyHex);
  }
}
