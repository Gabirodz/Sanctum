import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';

/// Storage abstraction for a device-bound random pepper mixed into PBKDF2 key
/// derivation alongside the user's vault passphrase.
///
/// The user's passphrase is **never** stored here; this store only holds a
/// random 32-byte hardware-keystore-sealed secret so offline guessing against
/// a copied `vault.sqlite` file cannot succeed without the device Keystore.
abstract class VaultDevicePepperStore {
  /// Reads the persisted 32-byte device pepper, or returns `null` if none is
  /// stored or keystore binding is disabled/unavailable on this platform.
  Future<Uint8List?> readPepper();

  /// Returns the existing device pepper or generates, persists, and returns a
  /// fresh 32-byte random pepper.
  ///
  /// Returns an empty [Uint8List] when keystore binding is disabled or the
  /// platform plugin is unavailable.
  Future<Uint8List> getOrCreatePepper();

  /// Permanently removes any persisted device pepper (e.g. during vault wipe).
  Future<void> deletePepper();
}

/// Android Keystore-backed [VaultDevicePepperStore] using
/// [FlutterSecureStorage] with `encryptedSharedPreferences: true`.
///
/// On non-Android platforms (or when [enabled] is `false`), or when the native
/// plugin is absent in host tests ([MissingPluginException]), reads gracefully
/// return `null` and writes return an empty buffer.
class SecureStorageVaultDevicePepperStore implements VaultDevicePepperStore {
  /// Secure storage entry key for the 32-byte base64-encoded device pepper.
  static const String storageKey = 'nativetavern_vault_device_pepper_v1';

  /// Length of the generated random device pepper in bytes (256 bits).
  static const int pepperLength = 32;

  final FlutterSecureStorage _storage;
  final bool enabled;

  SecureStorageVaultDevicePepperStore({
    FlutterSecureStorage? storage,
    bool? enabled,
  })  : _storage = storage ??
            const FlutterSecureStorage(
              aOptions: AndroidOptions(
                encryptedSharedPreferences: true,
              ),
            ),
        enabled = enabled ?? (!kIsWeb && Platform.isAndroid);

  @override
  Future<Uint8List?> readPepper() async {
    if (!enabled) {
      return null;
    }
    try {
      final encoded = await _storage.read(key: storageKey);
      if (encoded == null || encoded.isEmpty) {
        return null;
      }
      final decoded = Uint8List.fromList(base64Decode(encoded));
      if (decoded.isEmpty) {
        return null;
      }
      return decoded;
    } on MissingPluginException {
      return null;
    }
  }

  @override
  Future<Uint8List> getOrCreatePepper() async {
    if (!enabled) {
      return Uint8List(0);
    }
    final existing = await readPepper();
    if (existing != null && existing.isNotEmpty) {
      return existing;
    }

    final generated = VaultKeyDerivation.generateSalt(pepperLength);
    final encoded = base64Encode(generated);
    try {
      await _storage.write(key: storageKey, value: encoded);
      // R7: Read back from secure storage and verify byte-for-byte persistence
      // before binding a vault key to this device pepper.
      final verified = await readPepper();
      if (verified == null ||
          verified.length != generated.length ||
          !_bytesEqual(verified, generated)) {
        if (verified != null) {
          VaultKeyDerivation.zeroFill(verified);
        }
        await deletePepper();
        VaultKeyDerivation.zeroFill(generated);
        return Uint8List(0);
      }
      VaultKeyDerivation.zeroFill(verified);
      return generated;
    } on MissingPluginException {
      VaultKeyDerivation.zeroFill(generated);
      return Uint8List(0);
    } catch (_) {
      VaultKeyDerivation.zeroFill(generated);
      rethrow;
    }
  }

  static bool _bytesEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  @override
  Future<void> deletePepper() async {
    if (!enabled) {
      return;
    }
    try {
      await _storage.delete(key: storageKey);
    } on MissingPluginException {
      // No native secure storage registered in host unit tests.
    }
  }
}

/// Deterministic in-memory [VaultDevicePepperStore] for unit and widget tests.
class MemoryVaultDevicePepperStore implements VaultDevicePepperStore {
  Uint8List? _pepper;

  MemoryVaultDevicePepperStore({Uint8List? initialPepper})
      : _pepper = initialPepper != null && initialPepper.isNotEmpty
            ? Uint8List.fromList(initialPepper)
            : null;

  /// Whether a pepper is currently stored in memory.
  bool get hasPepper => _pepper != null && _pepper!.isNotEmpty;

  @override
  Future<Uint8List?> readPepper() async {
    final current = _pepper;
    if (current == null || current.isEmpty) {
      return null;
    }
    return Uint8List.fromList(current);
  }

  @override
  Future<Uint8List> getOrCreatePepper() async {
    final current = _pepper;
    if (current != null && current.isNotEmpty) {
      return Uint8List.fromList(current);
    }
    final generated = VaultKeyDerivation.generateSalt(
      SecureStorageVaultDevicePepperStore.pepperLength,
    );
    _pepper = generated;
    return Uint8List.fromList(generated);
  }

  @override
  Future<void> deletePepper() async {
    final current = _pepper;
    if (current != null) {
      VaultKeyDerivation.zeroFill(current);
      _pepper = null;
    }
  }
}
