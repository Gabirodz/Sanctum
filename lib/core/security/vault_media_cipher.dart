import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show visibleForTesting;
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:path/path.dart' as p;
import 'package:pointycastle/export.dart';

/// Vault-wrapped AES-256-GCM encryption at rest for local image media files
/// (`avatars/`, `chat_images/`, `backgrounds/`, `sprites/`, `moments/`) and
/// line-level encryption for local audit logs (`audit/*.jsonl`) (H8 / R18).
///
/// The 256-bit data-encryption key is generated randomly and stored inside the
/// SQLCipher-encrypted `global_states` table under [mediaKeyStateKey]. Because
/// SQLCipher wraps this key, changing the vault passphrase (`PRAGMA rekey`)
/// never requires re-encrypting media files on disk.
class VaultMediaCipher {
  /// Protected `global_states` key storing the base64-encoded 32-byte media key.
  /// Begins with `vault_` so backup restore never overwrites it.
  static const String mediaKeyStateKey = 'vault_media_key_v1';

  static final Uint8List _mediaMagicHeader = Uint8List.fromList(<int>[
    0x4E, // N
    0x54, // T
    0x4D, // M
    0x45, // E
    0x01, // v1
  ]);
  static const String _auditLinePrefix = 'NTAL1:';
  static final Uint8List _auditLineAad = Uint8List.fromList(
    utf8.encode('NTAL1'),
  );

  static const int _keyLength = 32;
  static const int _nonceLength = 12;
  static const int _authTagLength = 16;

  static const Set<String> _imageExtensions = <String>{
    '.png',
    '.jpg',
    '.jpeg',
    '.webp',
    '.gif',
    '.bmp',
    '.avif',
    '.heic',
    '.heif',
  };

  static final VaultMediaCipher instance = VaultMediaCipher._();

  VaultMediaCipher._();

  Uint8List? _activeKey;

  /// Set once a vault has provided the media key in this process. From then
  /// on, writes while the key is cleared (vault locked mid-write) fail closed
  /// instead of silently landing on disk as plaintext. Standalone unit tests
  /// that never load a vault key keep the plaintext passthrough.
  bool _vaultManaged = false;

  void _assertWritable() {
    if (_vaultManaged && _activeKey == null) {
      throw const VaultMediaLockedException();
    }
  }

  /// Returns `true` when an unlocked vault media key is active in memory.
  bool get hasActiveKey => _activeKey != null;

  /// Returns `true` when [pathValue] has a supported image file extension.
  static bool isImageMediaPath(String pathValue) {
    final ext = p.extension(pathValue).toLowerCase();
    return _imageExtensions.contains(ext);
  }

  /// Returns `true` if [bytes] begins with the `NTME\x01` encrypted-media header
  /// and is at least large enough to hold a nonce and GCM auth tag.
  static bool isEncryptedBytes(List<int> bytes) {
    if (bytes.length < _mediaMagicHeader.length + _nonceLength + _authTagLength) {
      return false;
    }
    for (var i = 0; i < _mediaMagicHeader.length; i++) {
      if (bytes[i] != _mediaMagicHeader[i]) return false;
    }
    return true;
  }

  /// Returns `true` if [line] is an encrypted audit-log line (`NTAL1:...`).
  static bool isEncryptedAuditLine(String line) {
    return line.startsWith(_auditLinePrefix);
  }

  /// Loads or creates the 256-bit vault media key inside the unlocked
  /// SQLCipher [database] and activates it in memory.
  Future<void> initializeFromDatabase(AppDatabase database) async {
    final existing = await (database.select(database.globalStates)
          ..where((t) => t.key.equals(mediaKeyStateKey)))
        .getSingleOrNull();
    if (existing != null && existing.value.isNotEmpty) {
      try {
        final decoded = base64Decode(existing.value.trim());
        if (decoded.length == _keyLength) {
          _setActiveKeyCopy(decoded);
          _vaultManaged = true;
          return;
        }
      } catch (_) {
        // Handled below.
      }
      // A stored key that does not decode to 32 bytes must never be silently
      // replaced: that would make every encrypted media file unreadable.
      throw StateError(
        'Stored vault media key is malformed; refusing to replace it.',
      );
    }

    final freshKey = VaultKeyDerivation.generateSalt(_keyLength);
    try {
      await database.into(database.globalStates).insertOnConflictUpdate(
            GlobalStatesCompanion.insert(
              key: mediaKeyStateKey,
              value: base64Encode(freshKey),
              updatedAt: DateTime.now().toUtc(),
            ),
          );
      _setActiveKeyCopy(freshKey);
      _vaultManaged = true;
    } finally {
      VaultKeyDerivation.zeroFill(freshKey);
    }
  }

  /// Clears the key and the vault-managed flag (unit/widget tests only).
  @visibleForTesting
  void resetForTesting() {
    clearKey();
    _vaultManaged = false;
  }

  /// Sets a raw 32-byte key directly (intended for unit/widget tests).
  void setKeyForTesting(Uint8List key) {
    if (key.length != _keyLength) {
      throw ArgumentError.value(
        key.length,
        'key.length',
        'Vault media key must be $_keyLength bytes.',
      );
    }
    _setActiveKeyCopy(key);
  }

  /// Zero-fills and clears the active media key from memory (called on vault
  /// lock and wipe).
  void clearKey() {
    final current = _activeKey;
    _activeKey = null;
    if (current != null) {
      VaultKeyDerivation.zeroFill(current);
    }
  }

  void _setActiveKeyCopy(Uint8List key) {
    final copy = Uint8List.fromList(key);
    final previous = _activeKey;
    _activeKey = copy;
    if (previous != null) {
      VaultKeyDerivation.zeroFill(previous);
    }
  }

  Uint8List _requireKey() {
    final key = _activeKey;
    if (key == null) {
      throw StateError('Vault media encryption key is not loaded (vault locked).');
    }
    return key;
  }

  /// Encrypts [plaintext] into `NTME\x01 || nonce(12) || ciphertext || tag(16)`.
  Uint8List encryptBytes(Uint8List plaintext) {
    final key = _requireKey();
    final nonce = _randomNonce();
    final cipher = GCMBlockCipher(AESEngine())
      ..init(
        true,
        AEADParameters(
          KeyParameter(key),
          _authTagLength * 8,
          nonce,
          _mediaMagicHeader,
        ),
      );
    final ciphertextAndTag = cipher.process(plaintext);
    final out = Uint8List(
      _mediaMagicHeader.length + nonce.length + ciphertextAndTag.length,
    );
    out.setRange(0, _mediaMagicHeader.length, _mediaMagicHeader);
    out.setRange(
      _mediaMagicHeader.length,
      _mediaMagicHeader.length + nonce.length,
      nonce,
    );
    out.setRange(
      _mediaMagicHeader.length + nonce.length,
      out.length,
      ciphertextAndTag,
    );
    return out;
  }

  /// Decrypts [data] if it carries the `NTME\x01` header; otherwise returns
  /// [data] unchanged (for backward compatibility with legacy plaintext files
  /// prior to migration or tests running without a vault).
  Uint8List decryptBytes(Uint8List data) {
    if (!isEncryptedBytes(data)) {
      return data;
    }
    final key = _requireKey();
    final nonceStart = _mediaMagicHeader.length;
    final nonceEnd = nonceStart + _nonceLength;
    final nonce = Uint8List.sublistView(data, nonceStart, nonceEnd);
    final ciphertextAndTag = Uint8List.sublistView(data, nonceEnd);
    final cipher = GCMBlockCipher(AESEngine())
      ..init(
        false,
        AEADParameters(
          KeyParameter(key),
          _authTagLength * 8,
          nonce,
          _mediaMagicHeader,
        ),
      );
    return cipher.process(ciphertextAndTag);
  }

  /// Writes [plaintextBytes] to [file], encrypting with AES-256-GCM when the
  /// vault media key is active. Uses a sibling `.tmp` file for atomic replace.
  Future<void> writeFile(File file, List<int> plaintextBytes) async {
    _assertWritable();
    await file.parent.create(recursive: true);
    final raw = plaintextBytes is Uint8List
        ? plaintextBytes
        : Uint8List.fromList(plaintextBytes);
    final payload = _activeKey != null && !isEncryptedBytes(raw)
        ? encryptBytes(raw)
        : raw;
    await _writeAtomicBytes(file, payload);
  }

  /// Reads [source] (decrypting if encrypted) and writes it to [destination]
  /// encrypted with the active vault media key.
  Future<void> copyIntoEncrypted(File source, File destination) async {
    final plaintext = await readFile(source);
    await writeFile(destination, plaintext);
  }

  /// Reads [file] and decrypts its contents if encrypted.
  Future<Uint8List> readFile(File file) async {
    final raw = await file.readAsBytes();
    return decryptBytes(raw);
  }

  /// Synchronously reads [file] and decrypts its contents if encrypted.
  Uint8List readFileSync(File file) {
    final raw = file.readAsBytesSync();
    return decryptBytes(raw);
  }

  /// Encrypts a single UTF-8 audit-log JSON line as `NTAL1:<base64>` when the
  /// vault key is active; returns [plaintextLine] unchanged when no key is
  /// loaded (for standalone unit tests without a vault). Throws
  /// [VaultMediaLockedException] if a vault key was loaded and then cleared.
  String encryptAuditLine(String plaintextLine) {
    _assertWritable();
    final key = _activeKey;
    if (key == null || isEncryptedAuditLine(plaintextLine)) {
      return plaintextLine;
    }
    final nonce = _randomNonce();
    final cipher = GCMBlockCipher(AESEngine())
      ..init(
        true,
        AEADParameters(
          KeyParameter(key),
          _authTagLength * 8,
          nonce,
          _auditLineAad,
        ),
      );
    final plaintextBytes = Uint8List.fromList(utf8.encode(plaintextLine));
    final ciphertextAndTag = cipher.process(plaintextBytes);
    final packed = Uint8List(nonce.length + ciphertextAndTag.length)
      ..setRange(0, nonce.length, nonce)
      ..setRange(nonce.length, nonce.length + ciphertextAndTag.length, ciphertextAndTag);
    return '$_auditLinePrefix${base64Encode(packed)}';
  }

  /// Decrypts an `NTAL1:<base64>` audit-log line, or returns [storedLine]
  /// unchanged if it is a legacy plaintext JSON line. Returns `null` if an
  /// encrypted line cannot be decrypted (e.g., locked vault or corrupted line).
  String? decryptAuditLine(String storedLine) {
    final trimmed = storedLine.trim();
    if (trimmed.isEmpty) return null;
    if (_vaultManaged && _activeKey == null) return null;
    if (!isEncryptedAuditLine(trimmed)) {
      return trimmed;
    }
    final key = _activeKey;
    if (key == null) return null;
    try {
      final packed = base64Decode(trimmed.substring(_auditLinePrefix.length));
      if (packed.length < _nonceLength + _authTagLength) return null;
      final nonce = Uint8List.sublistView(packed, 0, _nonceLength);
      final ciphertextAndTag = Uint8List.sublistView(packed, _nonceLength);
      final cipher = GCMBlockCipher(AESEngine())
        ..init(
          false,
          AEADParameters(
            KeyParameter(key),
            _authTagLength * 8,
            nonce,
            _auditLineAad,
          ),
        );
      final plaintext = cipher.process(ciphertextAndTag);
      return utf8.decode(plaintext);
    } catch (_) {
      return null;
    }
  }

  /// Encrypts any legacy plaintext image files found under [directories] in
  /// place. Skips files that are already encrypted, non-image files (such as
  /// sprite `pack.json` manifests), and temporary files.
  Future<int> migratePlaintextMediaDirectories(
    List<Directory> directories,
  ) async {
    if (_activeKey == null) return 0;
    var migrated = 0;
    for (final dir in directories) {
      if (!dir.existsSync()) continue;
      await for (final entity in dir.list(recursive: true, followLinks: false)) {
        if (entity is! File) continue;
        final name = p.basename(entity.path);
        if (name.endsWith('.tmp') || !isImageMediaPath(entity.path)) {
          continue;
        }
        try {
          final bytes = await entity.readAsBytes();
          if (bytes.isEmpty || isEncryptedBytes(bytes)) continue;
          final encrypted = encryptBytes(bytes);
          await _writeAtomicBytes(entity, encrypted);
          migrated++;
        } catch (_) {
          // Best-effort per-file migration; never block vault unlock.
        }
      }
    }
    return migrated;
  }

  /// Encrypts any legacy plaintext JSONL lines in [auditFile] in place.
  Future<int> migratePlaintextAuditLog(File auditFile) async {
    if (_activeKey == null || !auditFile.existsSync()) return 0;
    try {
      final raw = await auditFile.readAsString();
      if (raw.trim().isEmpty) return 0;
      final lines = const LineSplitter().convert(raw);
      var migrated = 0;
      final out = <String>[];
      for (final line in lines) {
        final trimmed = line.trim();
        if (trimmed.isEmpty) continue;
        if (isEncryptedAuditLine(trimmed)) {
          out.add(trimmed);
        } else {
          out.add(encryptAuditLine(trimmed));
          migrated++;
        }
      }
      if (migrated == 0) return 0;
      final tempFile = File('${auditFile.path}.tmp');
      await tempFile.writeAsString('${out.join('\n')}\n', flush: true);
      await tempFile.rename(auditFile.path);
      return migrated;
    } catch (_) {
      return 0;
    }
  }

  static Uint8List _randomNonce() {
    final random = Random.secure();
    final nonce = Uint8List(_nonceLength);
    for (var i = 0; i < _nonceLength; i++) {
      nonce[i] = random.nextInt(256);
    }
    return nonce;
  }

  static Future<void> _writeAtomicBytes(File target, Uint8List bytes) async {
    final tempFile = File(
      '${target.path}.${DateTime.now().microsecondsSinceEpoch}.tmp',
    );
    try {
      await tempFile.writeAsBytes(bytes, flush: true);
      await tempFile.rename(target.path);
    } catch (_) {
      try {
        if (tempFile.existsSync()) {
          await tempFile.delete();
        }
      } catch (_) {}
      rethrow;
    }
  }
}

/// Thrown when media or an audit line would be written after the vault locked.
class VaultMediaLockedException implements Exception {
  const VaultMediaLockedException();

  @override
  String toString() =>
      'VaultMediaLockedException: vault is locked; refusing plaintext write';
}
