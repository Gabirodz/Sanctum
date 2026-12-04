import 'dart:convert';
import 'dart:io';

import 'package:archive/archive.dart';
import 'package:flutter/foundation.dart';
import 'package:intl/intl.dart';
import 'package:native_tavern/core/security/vault_metadata.dart';
import 'package:native_tavern/data/database/database.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';

/// Service for SQLite/SQLCipher database archive backup and restore.
///
/// Prefers the encrypted vault (`vault.sqlite` + `vault_meta.json`) while
/// preserving backward compatibility with legacy unencrypted `database.sqlite`
/// files when no encrypted vault exists.
class SqliteBackupService {
  static const String vaultDatabaseFileName = 'vault.sqlite';
  static const String legacyDatabaseFileName = 'database.sqlite';
  static const String vaultMetadataFileName = VaultMetadata.defaultFileName;

  /// Default maximum `.ntbackup` archive file size (250 MiB).
  static const int defaultMaxArchiveBytes = 250 * 1024 * 1024;

  /// Default maximum number of ZIP entries permitted in a `.ntbackup` archive.
  static const int defaultMaxEntryCount = 500;

  /// Default maximum total uncompressed bytes permitted when extracting.
  static const int defaultMaxUncompressedBytes = 500 * 1024 * 1024;

  static SqliteBackupService? _instance;
  static SqliteBackupService get instance =>
      _instance ??= SqliteBackupService._();

  final String? _dataPathOverride;
  final String? _backupDirOverride;
  final int _maxArchiveBytes;
  final int _maxEntryCount;
  final int _maxUncompressedBytes;

  SqliteBackupService._({
    String? dataPathOverride,
    String? backupDirOverride,
    int maxArchiveBytes = defaultMaxArchiveBytes,
    int maxEntryCount = defaultMaxEntryCount,
    int maxUncompressedBytes = defaultMaxUncompressedBytes,
  })  : _dataPathOverride = dataPathOverride,
        _backupDirOverride = backupDirOverride,
        _maxArchiveBytes = maxArchiveBytes,
        _maxEntryCount = maxEntryCount,
        _maxUncompressedBytes = maxUncompressedBytes;

  /// Creates an isolated instance targeting custom directories (for tests).
  @visibleForTesting
  factory SqliteBackupService.forTesting({
    required String dataPath,
    String? backupDir,
    int maxArchiveBytes = defaultMaxArchiveBytes,
    int maxEntryCount = defaultMaxEntryCount,
    int maxUncompressedBytes = defaultMaxUncompressedBytes,
  }) {
    return SqliteBackupService._(
      dataPathOverride: dataPath,
      backupDirOverride: backupDir,
      maxArchiveBytes: maxArchiveBytes,
      maxEntryCount: maxEntryCount,
      maxUncompressedBytes: maxUncompressedBytes,
    );
  }

  Future<Directory> _getDataDirectory() async {
    if (_dataPathOverride != null) {
      return Directory(_dataPathOverride);
    }
    final dbFolder = await getApplicationDocumentsDirectory();
    return Directory(p.join(dbFolder.path, 'NativeTavern'));
  }

  Future<Directory> _getBackupDirectory() async {
    if (_backupDirOverride != null) {
      return Directory(_backupDirOverride);
    }
    final cacheDir = await getTemporaryDirectory();
    return Directory(p.join(cacheDir.path, 'backups'));
  }

  /// Returns the encrypted vault database file path (`vault.sqlite`).
  Future<File> getVaultDatabaseFile() async {
    final dataDir = await _getDataDirectory();
    return File(p.join(dataDir.path, vaultDatabaseFileName));
  }

  /// Returns the non-secret vault metadata file path (`vault_meta.json`).
  Future<File> getVaultMetadataFile() async {
    final dataDir = await _getDataDirectory();
    return File(p.join(dataDir.path, vaultMetadataFileName));
  }

  /// Returns the active database file path: `vault.sqlite` when present,
  /// falling back to legacy `database.sqlite` if only the legacy file exists.
  Future<File> getDatabaseFile() async {
    final dataDir = await _getDataDirectory();
    final vaultFile = File(p.join(dataDir.path, vaultDatabaseFileName));
    if (vaultFile.existsSync()) {
      return vaultFile;
    }
    final legacyFile = File(p.join(dataDir.path, legacyDatabaseFileName));
    if (legacyFile.existsSync()) {
      return legacyFile;
    }
    return vaultFile;
  }

  /// Get WAL and SHM files (SQLite journal files) for [databaseFile] (or the
  /// active database file when omitted).
  Future<List<File>> getJournalFiles({File? databaseFile}) async {
    final dbFile = databaseFile ?? await getDatabaseFile();
    final walFile = File('${dbFile.path}-wal');
    final shmFile = File('${dbFile.path}-shm');

    final files = <File>[];
    if (walFile.existsSync()) files.add(walFile);
    if (shmFile.existsSync()) files.add(shmFile);
    return files;
  }

  /// Creates a `.ntbackup` archive of the database.
  ///
  /// When [database] is supplied, checkpoints and truncates the WAL before
  /// reading database bytes so the backup is self-consistent. For encrypted
  /// vaults (`vault.sqlite`), includes `vault_meta.json` and marks metadata
  /// with `'encrypted': true`.
  Future<File> createBackup({
    String? customName,
    AppDatabase? database,
  }) async {
    if (database != null) {
      await database.checkpointWal();
    }

    final dbFile = await getDatabaseFile();
    if (!dbFile.existsSync()) {
      throw Exception('Database file not found');
    }

    final dbFileName = p.basename(dbFile.path);
    final isEncryptedVault = dbFileName == vaultDatabaseFileName;

    File? vaultMetaFile;
    if (isEncryptedVault) {
      vaultMetaFile = await getVaultMetadataFile();
      if (!vaultMetaFile.existsSync()) {
        throw StateError(
          'Vault metadata file ($vaultMetadataFileName) not found alongside '
          '$vaultDatabaseFileName.',
        );
      }
    }

    final backupDir = await _getBackupDirectory();
    await backupDir.create(recursive: true);

    final timestamp = DateFormat('yyyyMMdd_HHmmss').format(DateTime.now());
    final backupName = customName ?? 'NativeTavern_backup_$timestamp';
    final backupFile = File(p.join(backupDir.path, '$backupName.ntbackup'));

    debugPrint('[SqliteBackup] Creating backup: ${backupFile.path}');

    final dbBytes = await dbFile.readAsBytes();
    final archive = Archive();

    archive.addFile(ArchiveFile(dbFileName, dbBytes.length, dbBytes));

    if (isEncryptedVault && vaultMetaFile != null) {
      final metaBytes = await vaultMetaFile.readAsBytes();
      archive.addFile(
        ArchiveFile(vaultMetadataFileName, metaBytes.length, metaBytes),
      );
      debugPrint('[SqliteBackup] Added vault metadata: $vaultMetadataFileName');
    }

    final journalFiles = await getJournalFiles(databaseFile: dbFile);
    for (final jFile in journalFiles) {
      final bytes = await jFile.readAsBytes();
      final name = p.basename(jFile.path);
      archive.addFile(ArchiveFile(name, bytes.length, bytes));
      debugPrint('[SqliteBackup] Added journal file: $name');
    }

    final metadata = <String, dynamic>{
      'version': 2,
      'created_at': DateTime.now().toUtc().toIso8601String(),
      'app_version': '1.0.0',
      'schema_version': 23,
      'encrypted': isEncryptedVault,
      'database_file': dbFileName,
      if (isEncryptedVault) 'vault_meta_file': vaultMetadataFileName,
    };
    final metadataBytes = utf8.encode(jsonEncode(metadata));
    archive.addFile(
      ArchiveFile('metadata.json', metadataBytes.length, metadataBytes),
    );

    final zipBytes = ZipEncoder().encode(archive);
    if (zipBytes == null) {
      throw Exception('Failed to create backup archive');
    }

    await backupFile.writeAsBytes(zipBytes, flush: true);
    debugPrint(
      '[SqliteBackup] Backup created: ${backupFile.path} '
      '(${zipBytes.length} bytes, encrypted: $isEncryptedVault)',
    );

    return backupFile;
  }

  /// Restores database (and `vault_meta.json` for encrypted vault archives)
  /// from [backupFile].
  ///
  /// Mode:
  /// - `'replace'`: completely replaces the current database files
  /// - `'merge'`: not yet implemented
  Future<void> restoreBackup({
    required File backupFile,
    String mode = 'replace',
  }) async {
    debugPrint('[SqliteBackup] Restoring from: ${backupFile.path}');

    if (mode != 'replace') {
      throw Exception(
        'Merge mode not yet implemented. Please use replace mode.',
      );
    }

    final archiveSize = await backupFile.length();
    if (archiveSize > _maxArchiveBytes) {
      throw FormatException(
        'Backup archive exceeds maximum allowed size of '
        '$_maxArchiveBytes bytes (got $archiveSize bytes).',
      );
    }

    final bytes = await backupFile.readAsBytes();
    var entryCount = 0;
    var declaredUncompressedBytes = 0;
    final archive = ZipDecoder().decodeBytes(
      bytes,
      verify: true,
      callback: (ArchiveFile entry) {
        entryCount++;
        if (entryCount > _maxEntryCount) {
          throw FormatException(
            'Backup archive exceeds maximum entry count of $_maxEntryCount.',
          );
        }
        if (entry.size < 0) {
          throw const FormatException(
            'Backup archive contains an entry with a negative size.',
          );
        }
        declaredUncompressedBytes += entry.size;
        if (declaredUncompressedBytes > _maxUncompressedBytes) {
          throw FormatException(
            'Backup archive uncompressed size exceeds maximum allowed limit '
            'of $_maxUncompressedBytes bytes.',
          );
        }
      },
    );

    ArchiveFile? vaultArchiveFile;
    ArchiveFile? vaultMetaArchiveFile;
    ArchiveFile? legacyDbArchiveFile;

    for (final file in archive) {
      if (file.name == vaultDatabaseFileName) {
        vaultArchiveFile = file;
      } else if (file.name == vaultMetadataFileName) {
        vaultMetaArchiveFile = file;
      } else if (file.name == legacyDatabaseFileName) {
        legacyDbArchiveFile = file;
      }
    }

    if (vaultArchiveFile != null) {
      await _restoreEncryptedVaultBackup(
        archive: archive,
        vaultArchiveFile: vaultArchiveFile,
        vaultMetaArchiveFile: vaultMetaArchiveFile,
      );
      return;
    }

    if (legacyDbArchiveFile != null) {
      await _restoreLegacyBackup(
        archive: archive,
        legacyDbArchiveFile: legacyDbArchiveFile,
      );
      return;
    }

    throw Exception(
      'Invalid backup file: neither $vaultDatabaseFileName nor '
      '$legacyDatabaseFileName found',
    );
  }

  List<int> _readBoundedEntryBytes(
    ArchiveFile entry,
    _SqliteExtractionBudget budget,
  ) {
    final content = entry.content;
    if (content is! List<int>) {
      throw FormatException('Invalid archive entry content: ${entry.name}');
    }
    budget.consume(content.length);
    return content;
  }

  Future<void> _restoreEncryptedVaultBackup({
    required Archive archive,
    required ArchiveFile vaultArchiveFile,
    required ArchiveFile? vaultMetaArchiveFile,
  }) async {
    if (vaultMetaArchiveFile == null) {
      throw Exception(
        'Invalid encrypted backup file: $vaultMetadataFileName not found',
      );
    }

    final budget = _SqliteExtractionBudget(_maxUncompressedBytes);

    // Validate vault metadata JSON and read archive payloads before modifying
    // any live files on disk.
    final rawMetaBytes = _readBoundedEntryBytes(vaultMetaArchiveFile, budget);
    final rawMetaText = utf8.decode(rawMetaBytes);
    final decodedMeta = jsonDecode(rawMetaText);
    if (decodedMeta is! Map<String, dynamic>) {
      throw const FormatException(
        'Invalid encrypted backup: vault_meta.json must be a JSON object.',
      );
    }
    final parsedMetadata = VaultMetadata.fromJson(decodedMeta);
    final vaultBytes = _readBoundedEntryBytes(vaultArchiveFile, budget);

    final journalPayloads = <String, List<int>>{};
    for (final file in archive) {
      if (file.name == '$vaultDatabaseFileName-wal' ||
          file.name == '$vaultDatabaseFileName-shm') {
        final suffix = file.name.substring(file.name.lastIndexOf('-'));
        journalPayloads[suffix] = _readBoundedEntryBytes(file, budget);
      }
    }

    final vaultFile = await getVaultDatabaseFile();
    final metaFile = await getVaultMetadataFile();
    await vaultFile.parent.create(recursive: true);

    final stamp = DateTime.now().millisecondsSinceEpoch;
    final File? vaultSafetyFile = vaultFile.existsSync()
        ? File(p.join(vaultFile.parent.path, 'vault_before_restore_$stamp.sqlite'))
        : null;
    final File? metaSafetyFile = metaFile.existsSync()
        ? File(
            p.join(
              metaFile.parent.path,
              'vault_meta_before_restore_$stamp.json',
            ),
          )
        : null;
    final journalSafetyCopies = <String, File>{};

    if (vaultSafetyFile != null) {
      await vaultFile.copy(vaultSafetyFile.path);
      debugPrint(
        '[SqliteBackup] Current vault backed up to: ${vaultSafetyFile.path}',
      );
    }
    if (metaSafetyFile != null) {
      await metaFile.copy(metaSafetyFile.path);
    }

    final existingJournalFiles = await getJournalFiles(databaseFile: vaultFile);
    for (final jFile in existingJournalFiles) {
      final suffix = jFile.path.substring(jFile.path.lastIndexOf('-'));
      final safetyJournal = File(
        p.join(
          vaultFile.parent.path,
          'vault_before_restore_$stamp.sqlite$suffix',
        ),
      );
      await jFile.copy(safetyJournal.path);
      journalSafetyCopies[suffix] = safetyJournal;
    }

    try {
      for (final jFile in existingJournalFiles) {
        if (jFile.existsSync()) {
          await jFile.delete();
          debugPrint('[SqliteBackup] Deleted journal file: ${jFile.path}');
        }
      }

      await vaultFile.writeAsBytes(vaultBytes, flush: true);
      await parsedMetadata.writeAtomically(metaFile);

      for (final entry in journalPayloads.entries) {
        final jFile = File('${vaultFile.path}${entry.key}');
        await jFile.writeAsBytes(entry.value, flush: true);
        debugPrint('[SqliteBackup] Restored journal file: ${jFile.path}');
      }

      // Verify restored vault and metadata before pruning safety copies.
      if (!vaultFile.existsSync() ||
          await vaultFile.length() != vaultBytes.length) {
        throw StateError('Restored vault database verification failed.');
      }
      await VaultMetadata.readFromFile(metaFile);
      debugPrint('[SqliteBackup] Encrypted vault and metadata restored');
    } catch (_) {
      // Roll back live files from safety copies if restore failed mid-flight.
      try {
        for (final suffix in const ['-wal', '-shm']) {
          final liveJournal = File('${vaultFile.path}$suffix');
          if (liveJournal.existsSync()) {
            await liveJournal.delete();
          }
        }
        if (vaultSafetyFile != null && vaultSafetyFile.existsSync()) {
          await vaultSafetyFile.copy(vaultFile.path);
        }
        if (metaSafetyFile != null && metaSafetyFile.existsSync()) {
          await metaSafetyFile.copy(metaFile.path);
        }
        for (final entry in journalSafetyCopies.entries) {
          if (entry.value.existsSync()) {
            await entry.value.copy('${vaultFile.path}${entry.key}');
          }
        }
      } catch (rollbackError) {
        debugPrint('[SqliteBackup] Rollback warning: $rollbackError');
      } finally {
        await _deleteSafetyFiles([
          if (vaultSafetyFile != null) vaultSafetyFile,
          if (metaSafetyFile != null) metaSafetyFile,
          ...journalSafetyCopies.values,
        ]);
      }
      rethrow;
    }

    // Verified restore succeeded — prune safety copies so old-passphrase
    // decryptable copies do not remain on disk.
    await _pruneRestoreSafetyCopies(vaultFile.parent);
  }

  Future<void> _deleteSafetyFiles(Iterable<File> files) async {
    for (final file in files) {
      try {
        if (file.existsSync()) {
          await file.delete();
        }
      } catch (_) {
        // Best-effort cleanup.
      }
    }
  }

  Future<void> _pruneRestoreSafetyCopies(Directory directory) async {
    if (!directory.existsSync()) return;
    await for (final entity in directory.list(followLinks: false)) {
      if (entity is! File) continue;
      final name = p.basename(entity.path);
      if (name.startsWith('vault_before_restore_') ||
          name.startsWith('vault_meta_before_restore_')) {
        try {
          await entity.delete();
        } catch (_) {
          // Best-effort cleanup.
        }
      }
    }
  }

  Future<void> _restoreLegacyBackup({
    required Archive archive,
    required ArchiveFile legacyDbArchiveFile,
  }) async {
    throw UnsupportedError(
      'Legacy unencrypted SQLite backups cannot be restored into an '
      'encrypted vault. Use an encrypted backup instead.',
    );
  }

  /// Get backup file size
  int getBackupSize(File backupFile) {
    return backupFile.lengthSync();
  }

  /// Format file size for display
  String formatFileSize(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    if (bytes < 1024 * 1024 * 1024) {
      return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
    }
    return '${(bytes / (1024 * 1024 * 1024)).toStringAsFixed(1)} GB';
  }
}

final class _SqliteExtractionBudget {
  final int maxBytes;
  int _consumed = 0;

  _SqliteExtractionBudget(this.maxBytes);

  void consume(int byteCount) {
    _consumed += byteCount;
    if (_consumed > maxBytes) {
      throw FormatException(
        'Backup archive uncompressed size exceeds maximum allowed limit '
        'of $maxBytes bytes.',
      );
    }
  }
}
