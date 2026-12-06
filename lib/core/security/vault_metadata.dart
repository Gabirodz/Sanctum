import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:native_tavern/core/security/vault_key_derivation.dart';

/// Immutable non-secret metadata persisted alongside the encrypted SQLCipher
/// database so NativeTavern can re-derive the vault key on subsequent launches.
///
/// This record **never** stores a user passphrase or any derived key material.
class VaultMetadata {
  /// Current metadata schema version.
  static const int currentSchemaVersion = 1;

  /// Default KDF identifier persisted in vault metadata.
  static const String defaultKdf = 'pbkdf2-sha256';

  /// Conventional filename for persisted vault metadata.
  static const String defaultFileName = 'vault_meta.json';

  /// Minimum accepted PBKDF2 iteration count (R16: blocks downgrade tampering).
  static const int minIterations = 100000;

  /// Maximum accepted PBKDF2 iteration count (R16: blocks KDF DoS tampering).
  static const int maxIterations = 5000000;

  /// Accepted salt byte lengths.
  static const int minSaltBytes = 16;
  static const int maxSaltBytes = 128;

  final int schemaVersion;
  final String kdf;
  final int iterations;
  final String saltHex;
  final DateTime createdAt;
  final DateTime updatedAt;
  final bool keystoreBound;

  VaultMetadata({
    this.schemaVersion = currentSchemaVersion,
    this.kdf = defaultKdf,
    required this.iterations,
    required String saltHex,
    required DateTime createdAt,
    required DateTime updatedAt,
    this.keystoreBound = false,
  })  : saltHex = saltHex.toLowerCase(),
        createdAt = createdAt.toUtc(),
        updatedAt = updatedAt.toUtc() {
    if (schemaVersion < 1) {
      throw ArgumentError.value(
        schemaVersion,
        'schemaVersion',
        'Schema version must be at least 1.',
      );
    }
    if (kdf.trim().isEmpty) {
      throw ArgumentError.value(kdf, 'kdf', 'KDF identifier must not be empty.');
    }
    if (iterations < minIterations || iterations > maxIterations) {
      throw ArgumentError.value(
        iterations,
        'iterations',
        'Iteration count must be between $minIterations and $maxIterations.',
      );
    }
    if (this.saltHex.isEmpty) {
      throw ArgumentError.value(saltHex, 'saltHex', 'Salt hex must not be empty.');
    }
    // Validate that saltHex decodes cleanly as hex bytes within safe bounds.
    final decoded = VaultKeyDerivation.hexToBytes(this.saltHex);
    if (decoded.length < minSaltBytes || decoded.length > maxSaltBytes) {
      throw ArgumentError.value(
        saltHex,
        'saltHex',
        'Salt length must be between $minSaltBytes and $maxSaltBytes bytes.',
      );
    }
  }

  /// Creates fresh metadata for a newly initialized vault.
  factory VaultMetadata.create({
    Uint8List? salt,
    int iterations = VaultKeyDerivation.defaultIterations,
    DateTime? now,
    bool keystoreBound = false,
  }) {
    final effectiveSalt = salt ?? VaultKeyDerivation.generateSalt();
    final timestamp = (now ?? DateTime.now()).toUtc();
    return VaultMetadata(
      schemaVersion: currentSchemaVersion,
      kdf: defaultKdf,
      iterations: iterations,
      saltHex: VaultKeyDerivation.bytesToHex(effectiveSalt),
      createdAt: timestamp,
      updatedAt: timestamp,
      keystoreBound: keystoreBound,
    );
  }

  /// Decodes the persisted [saltHex] into raw salt bytes.
  Uint8List get saltBytes => VaultKeyDerivation.hexToBytes(saltHex);

  /// Returns a copy with selectively updated fields.
  VaultMetadata copyWith({
    int? schemaVersion,
    String? kdf,
    int? iterations,
    String? saltHex,
    DateTime? createdAt,
    DateTime? updatedAt,
    bool? keystoreBound,
  }) {
    return VaultMetadata(
      schemaVersion: schemaVersion ?? this.schemaVersion,
      kdf: kdf ?? this.kdf,
      iterations: iterations ?? this.iterations,
      saltHex: saltHex ?? this.saltHex,
      createdAt: createdAt ?? this.createdAt,
      updatedAt: updatedAt ?? this.updatedAt,
      keystoreBound: keystoreBound ?? this.keystoreBound,
    );
  }

  /// Serializes non-secret vault metadata into a JSON-compatible map.
  Map<String, dynamic> toJson() {
    return <String, dynamic>{
      'schemaVersion': schemaVersion,
      'kdf': kdf,
      'iterations': iterations,
      'saltHex': saltHex,
      'createdAt': createdAt.toUtc().toIso8601String(),
      'updatedAt': updatedAt.toUtc().toIso8601String(),
      'keystoreBound': keystoreBound,
    };
  }

  /// Parses and validates [VaultMetadata] from a decoded JSON map.
  ///
  /// Throws a [FormatException] if any required field is missing, malformed,
  /// or uses an unsupported schema version or KDF.
  factory VaultMetadata.fromJson(Map<String, dynamic> json) {
    final rawSchemaVersion = json['schemaVersion'];
    if (rawSchemaVersion is! int ||
        rawSchemaVersion < 1 ||
        rawSchemaVersion > currentSchemaVersion) {
      throw FormatException(
        'Unsupported vault metadata schemaVersion: $rawSchemaVersion',
      );
    }

    final rawKdf = json['kdf'];
    if (rawKdf is! String || rawKdf != defaultKdf) {
      throw FormatException('Unsupported vault metadata kdf: $rawKdf');
    }

    final rawIterations = json['iterations'];
    if (rawIterations is! int ||
        rawIterations < minIterations ||
        rawIterations > maxIterations) {
      throw FormatException(
        'Invalid vault metadata iterations: $rawIterations '
        '(must be between $minIterations and $maxIterations).',
      );
    }

    final rawSaltHex = json['saltHex'];
    if (rawSaltHex is! String || rawSaltHex.isEmpty) {
      throw const FormatException('Missing or invalid vault metadata saltHex.');
    }
    final decodedSalt = VaultKeyDerivation.hexToBytes(rawSaltHex);
    if (decodedSalt.length < minSaltBytes ||
        decodedSalt.length > maxSaltBytes) {
      throw FormatException(
        'Vault metadata salt length ${decodedSalt.length} is out of bounds '
        '($minSaltBytes..$maxSaltBytes bytes).',
      );
    }

    final rawCreatedAt = json['createdAt'];
    if (rawCreatedAt is! String) {
      throw const FormatException('Missing or invalid vault metadata createdAt.');
    }
    final createdAt = DateTime.parse(rawCreatedAt).toUtc();

    final rawUpdatedAt = json['updatedAt'];
    if (rawUpdatedAt is! String) {
      throw const FormatException('Missing or invalid vault metadata updatedAt.');
    }
    final updatedAt = DateTime.parse(rawUpdatedAt).toUtc();

    final rawKeystoreBound = json['keystoreBound'];
    if (rawKeystoreBound != null && rawKeystoreBound is! bool) {
      throw FormatException(
        'Invalid vault metadata keystoreBound: $rawKeystoreBound',
      );
    }
    final keystoreBound = rawKeystoreBound as bool? ?? false;

    return VaultMetadata(
      schemaVersion: rawSchemaVersion,
      kdf: rawKdf,
      iterations: rawIterations,
      saltHex: rawSaltHex.toLowerCase(),
      createdAt: createdAt,
      updatedAt: updatedAt,
      keystoreBound: keystoreBound,
    );
  }

  /// Reads and parses [VaultMetadata] from [file].
  ///
  /// Returns `null` if [file] does not exist. Throws [FormatException] if the
  /// file exists but contains invalid or corrupted metadata JSON.
  static Future<VaultMetadata?> readFromFile(File file) async {
    if (!file.existsSync()) {
      return null;
    }

    final String rawContents;
    try {
      rawContents = await file.readAsString();
    } on PathNotFoundException {
      return null;
    }

    final Object? decoded = jsonDecode(rawContents);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException(
        'Vault metadata file must contain a JSON object.',
      );
    }
    return VaultMetadata.fromJson(decoded);
  }

  /// Atomically writes this metadata to [file] by flushing to a sibling `.tmp`
  /// file first and then renaming it into place.
  Future<void> writeAtomically(File file) async {
    await file.parent.create(recursive: true);
    final tempFile = File('${file.path}.tmp');
    final encoded = '${const JsonEncoder.withIndent('  ').convert(toJson())}\n';

    try {
      await tempFile.writeAsString(encoded, flush: true);
      await tempFile.rename(file.path);
    } catch (_) {
      if (tempFile.existsSync()) {
        try {
          await tempFile.delete();
        } catch (_) {
          // Best-effort cleanup of orphaned temp file.
        }
      }
      rethrow;
    }
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is VaultMetadata &&
        other.schemaVersion == schemaVersion &&
        other.kdf == kdf &&
        other.iterations == iterations &&
        other.saltHex == saltHex &&
        other.createdAt == createdAt &&
        other.updatedAt == updatedAt &&
        other.keystoreBound == keystoreBound;
  }

  @override
  int get hashCode => Object.hash(
        schemaVersion,
        kdf,
        iterations,
        saltHex,
        createdAt,
        updatedAt,
        keystoreBound,
      );

  @override
  String toString() {
    return 'VaultMetadata('
        'schemaVersion: $schemaVersion, '
        'kdf: $kdf, '
        'iterations: $iterations, '
        'keystoreBound: $keystoreBound, '
        'createdAt: ${createdAt.toIso8601String()}, '
        'updatedAt: ${updatedAt.toIso8601String()}'
        ')';
  }
}
