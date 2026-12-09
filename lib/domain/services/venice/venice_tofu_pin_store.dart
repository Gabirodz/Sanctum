import 'dart:convert';

import 'package:drift/drift.dart' as drift;
import 'package:native_tavern/data/database/database.dart';
import 'package:native_tavern/domain/models/venice_e2ee.dart';

/// Trust-on-first-use (TOFU) pin store for Venice Intel TDX enclave code
/// measurements (`MRTD` + `RTMR0..RTMR3`) scoped per `(apiUrl, modelId)` (S6).
///
/// On first successful attestation for a given endpoint and model, the
/// observed measurement set is remembered locally. Subsequent attestations
/// must match the remembered measurements; any change fails closed and returns
/// [VeniceTofuPinStatus.changed] without overwriting the stored pin until the
/// user explicitly inspects the diff and calls [acceptNewMeasurements].
abstract class VeniceTofuPinStore {
  /// `global_states` key used for durable SQLCipher persistence.
  static const String globalStateKey = 'venice_tofu_measurement_pins';

  /// Normalizes an API base URL for TOFU pin keying: trims whitespace, strips
  /// trailing slashes, and lowercases scheme and host.
  static String normalizeApiUrl(String apiUrl) {
    final trimmed = apiUrl.trim().replaceAll(RegExp(r'/+$'), '');
    if (trimmed.isEmpty) return '';
    final uri = Uri.tryParse(trimmed);
    if (uri == null || !uri.hasScheme || uri.host.isEmpty) {
      return trimmed;
    }
    final normalizedPath = uri.path.replaceAll(RegExp(r'/+$'), '');
    return Uri(
      scheme: uri.scheme.toLowerCase(),
      userInfo: uri.userInfo.isEmpty ? null : uri.userInfo,
      host: uri.host.toLowerCase(),
      port: uri.hasPort ? uri.port : null,
      path: normalizedPath,
    ).toString();
  }

  /// Normalizes a model identifier for TOFU pin keying.
  static String normalizeModelId(String modelId) => modelId.trim();

  /// Canonical lookup key for an `(apiUrl, modelId)` pair.
  static String pinStorageKey(String apiUrl, String modelId) =>
      '${normalizeApiUrl(apiUrl)}|${normalizeModelId(modelId)}';

  /// Verifies [observed] against any existing TOFU pin for `(apiUrl, modelId)`:
  /// - No existing pin: persists [observed] and returns
  ///   [VeniceTofuPinStatus.firstUsePinned].
  /// - Matches existing pin: updates `lastVerifiedAt` and returns
  ///   [VeniceTofuPinStatus.matched].
  /// - Differs from existing pin: does NOT overwrite the stored pin and
  ///   returns [VeniceTofuPinStatus.changed] with both `pinned` and `observed`.
  Future<VeniceTofuCheckResult> verifyOrPin({
    required String apiUrl,
    required String modelId,
    required VeniceEnclaveMeasurements observed,
    DateTime? now,
  });

  /// Replaces (or creates) the TOFU pin for `(apiUrl, modelId)` with
  /// [observed] after explicit user approval.
  Future<VeniceTofuMeasurementPin> acceptNewMeasurements({
    required String apiUrl,
    required String modelId,
    required VeniceEnclaveMeasurements observed,
    DateTime? now,
  });

  /// Returns the currently stored pin for `(apiUrl, modelId)`, or `null`.
  Future<VeniceTofuMeasurementPin?> getPin({
    required String apiUrl,
    required String modelId,
  });

  /// Removes the stored pin for `(apiUrl, modelId)`, if present.
  Future<void> clearPin({
    required String apiUrl,
    required String modelId,
  });
}

VeniceTofuCheckResult _evaluateAndUpdateMap({
  required Map<String, VeniceTofuMeasurementPin> pins,
  required String apiUrl,
  required String modelId,
  required VeniceEnclaveMeasurements observed,
  required DateTime timestampUtc,
}) {
  final normUrl = VeniceTofuPinStore.normalizeApiUrl(apiUrl);
  final normModel = VeniceTofuPinStore.normalizeModelId(modelId);
  final key = VeniceTofuPinStore.pinStorageKey(normUrl, normModel);
  final existing = pins[key];

  if (existing == null) {
    final created = VeniceTofuMeasurementPin(
      apiUrl: normUrl,
      modelId: normModel,
      measurements: observed,
      firstSeenAt: timestampUtc,
      lastVerifiedAt: timestampUtc,
    );
    pins[key] = created;
    return VeniceTofuCheckResult(
      status: VeniceTofuPinStatus.firstUsePinned,
      pinned: created,
      observed: observed,
      message:
          'First-use Venice enclave code fingerprint remembered (${observed.shortFingerprint}).',
    );
  }

  if (existing.measurements == observed) {
    final updated = existing.copyWith(lastVerifiedAt: timestampUtc);
    pins[key] = updated;
    return VeniceTofuCheckResult(
      status: VeniceTofuPinStatus.matched,
      pinned: updated,
      observed: observed,
      message:
          'Venice enclave code fingerprint matches remembered pin (${observed.shortFingerprint}).',
    );
  }

  // Mismatch: NEVER overwrite the existing pin automatically.
  final changedRegisters = existing.measurements.diffFields(observed);
  final registerSummary = changedRegisters.isNotEmpty
      ? changedRegisters.join(', ')
      : 'measurements';
  return VeniceTofuCheckResult(
    status: VeniceTofuPinStatus.changed,
    pinned: existing,
    observed: observed,
    message:
        'Venice enclave code fingerprint changed since first use ($registerSummary modified; '
        'remembered ${existing.measurements.shortFingerprint} -> observed ${observed.shortFingerprint}). '
        'Review whether Venice rolled out a model update before accepting the new fingerprint.',
  );
}

/// In-memory [VeniceTofuPinStore] suitable for unit tests and as a safe
/// session-scoped default when no [AppDatabase] is injected.
class MemoryVeniceTofuPinStore implements VeniceTofuPinStore {
  final Map<String, VeniceTofuMeasurementPin> _pins =
      <String, VeniceTofuMeasurementPin>{};

  @override
  Future<VeniceTofuCheckResult> verifyOrPin({
    required String apiUrl,
    required String modelId,
    required VeniceEnclaveMeasurements observed,
    DateTime? now,
  }) async {
    return _evaluateAndUpdateMap(
      pins: _pins,
      apiUrl: apiUrl,
      modelId: modelId,
      observed: observed,
      timestampUtc: (now ?? DateTime.now()).toUtc(),
    );
  }

  @override
  Future<VeniceTofuMeasurementPin> acceptNewMeasurements({
    required String apiUrl,
    required String modelId,
    required VeniceEnclaveMeasurements observed,
    DateTime? now,
  }) async {
    final normUrl = VeniceTofuPinStore.normalizeApiUrl(apiUrl);
    final normModel = VeniceTofuPinStore.normalizeModelId(modelId);
    final key = VeniceTofuPinStore.pinStorageKey(normUrl, normModel);
    final ts = (now ?? DateTime.now()).toUtc();
    final pin = VeniceTofuMeasurementPin(
      apiUrl: normUrl,
      modelId: normModel,
      measurements: observed,
      firstSeenAt: ts,
      lastVerifiedAt: ts,
    );
    _pins[key] = pin;
    return pin;
  }

  @override
  Future<VeniceTofuMeasurementPin?> getPin({
    required String apiUrl,
    required String modelId,
  }) async {
    return _pins[VeniceTofuPinStore.pinStorageKey(apiUrl, modelId)];
  }

  @override
  Future<void> clearPin({
    required String apiUrl,
    required String modelId,
  }) async {
    _pins.remove(VeniceTofuPinStore.pinStorageKey(apiUrl, modelId));
  }
}

/// Durable SQLCipher-backed [VeniceTofuPinStore] storing TOFU pins in
/// `global_states` under [VeniceTofuPinStore.globalStateKey]
/// (`'venice_tofu_measurement_pins'`).
class DatabaseVeniceTofuPinStore implements VeniceTofuPinStore {
  final AppDatabase _db;
  final String storageKey;
  Future<void> _serialQueue = Future<void>.value();

  DatabaseVeniceTofuPinStore(
    this._db, {
    this.storageKey = VeniceTofuPinStore.globalStateKey,
  });

  Future<T> _enqueue<T>(Future<T> Function() action) {
    final completer = _serialQueue.then((_) => action());
    // Ensure a failed operation never poisons subsequent operations in the queue.
    _serialQueue = completer.then<void>((_) {}, onError: (_, __) {});
    return completer;
  }

  Future<Map<String, VeniceTofuMeasurementPin>> _readPins() async {
    final row = await (_db.select(_db.globalStates)
          ..where((t) => t.key.equals(storageKey)))
        .getSingleOrNull();
    if (row == null || row.value.trim().isEmpty) {
      return <String, VeniceTofuMeasurementPin>{};
    }

    final dynamic decoded = jsonDecode(row.value);
    if (decoded is! Map<dynamic, dynamic>) {
      throw const VeniceE2eeSecurityException(
        'corrupt_tofu_pin_store',
        'Stored Venice TOFU measurement pin table is corrupted (expected JSON object).',
      );
    }

    final Map<dynamic, dynamic> rawPins;
    if (decoded['pins'] is Map<dynamic, dynamic>) {
      rawPins = decoded['pins'] as Map<dynamic, dynamic>;
    } else if (decoded.containsKey('version') && decoded['pins'] == null) {
      rawPins = const <String, dynamic>{};
    } else {
      rawPins = decoded;
    }

    final result = <String, VeniceTofuMeasurementPin>{};
    for (final entry in rawPins.entries) {
      final rawVal = entry.value;
      if (rawVal is! Map<dynamic, dynamic>) {
        throw const VeniceE2eeSecurityException(
          'corrupt_tofu_pin_store',
          'Stored Venice TOFU measurement pin entry is malformed.',
        );
      }
      final map = rawVal.map(
        (dynamic k, dynamic v) => MapEntry<String, dynamic>(k.toString(), v),
      );
      final pin = VeniceTofuMeasurementPin.fromJson(map);
      final canonicalKey =
          VeniceTofuPinStore.pinStorageKey(pin.apiUrl, pin.modelId);
      result[canonicalKey.isNotEmpty ? canonicalKey : entry.key.toString()] =
          pin;
    }
    return result;
  }

  Future<void> _writePins(
    Map<String, VeniceTofuMeasurementPin> pins,
    DateTime updatedAtUtc,
  ) async {
    final payload = <String, dynamic>{
      'version': 1,
      'pins': <String, dynamic>{
        for (final entry in pins.entries) entry.key: entry.value.toJson(),
      },
    };
    await _db.into(_db.globalStates).insert(
          GlobalStatesCompanion(
            key: drift.Value(storageKey),
            value: drift.Value(jsonEncode(payload)),
            updatedAt: drift.Value(updatedAtUtc),
          ),
          mode: drift.InsertMode.insertOrReplace,
        );
  }

  @override
  Future<VeniceTofuCheckResult> verifyOrPin({
    required String apiUrl,
    required String modelId,
    required VeniceEnclaveMeasurements observed,
    DateTime? now,
  }) {
    return _enqueue(() async {
      final ts = (now ?? DateTime.now()).toUtc();
      final pins = await _readPins();
      final result = _evaluateAndUpdateMap(
        pins: pins,
        apiUrl: apiUrl,
        modelId: modelId,
        observed: observed,
        timestampUtc: ts,
      );
      if (result.status != VeniceTofuPinStatus.changed) {
        await _writePins(pins, ts);
      }
      return result;
    });
  }

  @override
  Future<VeniceTofuMeasurementPin> acceptNewMeasurements({
    required String apiUrl,
    required String modelId,
    required VeniceEnclaveMeasurements observed,
    DateTime? now,
  }) {
    return _enqueue(() async {
      final ts = (now ?? DateTime.now()).toUtc();
      final normUrl = VeniceTofuPinStore.normalizeApiUrl(apiUrl);
      final normModel = VeniceTofuPinStore.normalizeModelId(modelId);
      final key = VeniceTofuPinStore.pinStorageKey(normUrl, normModel);
      final pins = await _readPins();
      final pin = VeniceTofuMeasurementPin(
        apiUrl: normUrl,
        modelId: normModel,
        measurements: observed,
        firstSeenAt: ts,
        lastVerifiedAt: ts,
      );
      pins[key] = pin;
      await _writePins(pins, ts);
      return pin;
    });
  }

  @override
  Future<VeniceTofuMeasurementPin?> getPin({
    required String apiUrl,
    required String modelId,
  }) {
    return _enqueue(() async {
      final pins = await _readPins();
      return pins[VeniceTofuPinStore.pinStorageKey(apiUrl, modelId)];
    });
  }

  @override
  Future<void> clearPin({
    required String apiUrl,
    required String modelId,
  }) {
    return _enqueue(() async {
      final ts = DateTime.now().toUtc();
      final key = VeniceTofuPinStore.pinStorageKey(apiUrl, modelId);
      final pins = await _readPins();
      if (pins.remove(key) != null) {
        await _writePins(pins, ts);
      }
    });
  }
}
