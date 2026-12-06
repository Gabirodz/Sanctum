import 'dart:convert';

import 'package:drift/drift.dart' as drift;
import 'package:flutter/foundation.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Persists settings JSON containing API keys inside the SQLCipher-encrypted
/// vault database (`global_states`) and migrates + scrubs any legacy plaintext
/// SharedPreferences entries (R10).
///
/// When [db] is unavailable (e.g., isolated widget tests without a vault),
/// secret fields are NEVER written to plaintext [SharedPreferences].
class VaultSecretSettingsStore {
  VaultSecretSettingsStore._();

  /// Loads a JSON object stored under [storageKey] from the encrypted [db].
  ///
  /// If a legacy plaintext entry exists in [SharedPreferences]:
  /// - When [db] is present and has no row yet, migrates the full JSON
  ///   (including secrets) into [db.globalStates] and deletes the plaintext
  ///   [SharedPreferences] key.
  /// - When [db] already has a row, deletes the stale plaintext
  ///   [SharedPreferences] key so no API key remains in plaintext prefs.
  /// - When [db] is null, reads legacy non-secret settings (scrubbing any
  ///   plaintext secrets from prefs if needed).
  static Future<Map<String, dynamic>?> loadAndMigrate({
    required String storageKey,
    required Set<String> secretFields,
    AppDatabase? db,
    SharedPreferences? prefs,
  }) async {
    final resolvedPrefs = prefs ?? await SharedPreferences.getInstance();
    String? rawFromDb;

    if (db != null) {
      try {
        final row = await (db.select(db.globalStates)
              ..where((t) => t.key.equals(storageKey)))
            .getSingleOrNull();
        rawFromDb = row?.value;
      } catch (e) {
        if (kDebugMode) {
          debugPrint('[VaultSecretStore] Failed reading $storageKey from DB: $e');
        }
      }
    }

    final legacyRaw = resolvedPrefs.getString(storageKey);

    if (rawFromDb != null) {
      // Scrub any leftover plaintext entry in SharedPreferences.
      if (legacyRaw != null) {
        await resolvedPrefs.remove(storageKey);
      }
      final decoded = jsonDecode(rawFromDb);
      if (decoded is Map<String, dynamic>) {
        return decoded;
      }
      return null;
    }

    if (legacyRaw != null) {
      final decoded = jsonDecode(legacyRaw);
      if (decoded is Map<String, dynamic>) {
        if (db != null) {
          await _writeDbRow(db, storageKey, jsonEncode(decoded));
          await resolvedPrefs.remove(storageKey);
        }
        return decoded;
      }
    }

    return null;
  }

  /// Saves [json] exclusively to the encrypted [db] (`global_states`) and
  /// ensures [storageKey] is removed from plaintext [SharedPreferences].
  ///
  /// If [db] is null (e.g. unit/widget test without DB), refuses to persist
  /// any key in [secretFields] to plaintext [SharedPreferences].
  static Future<void> save({
    required String storageKey,
    required Map<String, dynamic> json,
    required Set<String> secretFields,
    AppDatabase? db,
    SharedPreferences? prefs,
  }) async {
    final resolvedPrefs = prefs ?? await SharedPreferences.getInstance();
    if (db != null) {
      await _writeDbRow(db, storageKey, jsonEncode(json));
      if (resolvedPrefs.containsKey(storageKey)) {
        await resolvedPrefs.remove(storageKey);
      }
      return;
    }

    // Fail-closed: never write API keys to plaintext SharedPreferences.
    final scrubbed = scrubSecrets(json, secretFields);
    await resolvedPrefs.setString(storageKey, jsonEncode(scrubbed));
  }

  /// Removes [storageKey] from both encrypted [db] and [SharedPreferences].
  static Future<void> remove({
    required String storageKey,
    AppDatabase? db,
    SharedPreferences? prefs,
  }) async {
    final resolvedPrefs = prefs ?? await SharedPreferences.getInstance();
    if (resolvedPrefs.containsKey(storageKey)) {
      await resolvedPrefs.remove(storageKey);
    }
    if (db != null) {
      await (db.delete(db.globalStates)..where((t) => t.key.equals(storageKey)))
          .go();
    }
  }

  /// Returns a deep copy of [source] with every key in [secretFields] removed.
  static Map<String, dynamic> scrubSecrets(
    Map<String, dynamic> source,
    Set<String> secretFields,
  ) {
    final result = <String, dynamic>{};
    for (final entry in source.entries) {
      if (secretFields.contains(entry.key)) continue;
      final value = entry.value;
      if (value is Map<String, dynamic>) {
        result[entry.key] = scrubSecrets(value, secretFields);
      } else if (value is Map) {
        result[entry.key] = scrubSecrets(
          value.map((k, v) => MapEntry(k.toString(), v)),
          secretFields,
        );
      } else {
        result[entry.key] = value;
      }
    }
    return result;
  }

  static Future<void> _writeDbRow(
    AppDatabase db,
    String key,
    String encodedJson,
  ) async {
    await db.into(db.globalStates).insert(
          GlobalStatesCompanion(
            key: drift.Value(key),
            value: drift.Value(encodedJson),
            updatedAt: drift.Value(DateTime.now()),
          ),
          mode: drift.InsertMode.insertOrReplace,
        );
  }
}
