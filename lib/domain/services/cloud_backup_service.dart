import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:native_tavern/core/security/bounded_zip.dart';
import 'package:native_tavern/core/security/vault_key_derivation.dart';
import 'package:native_tavern/core/security/vault_media_cipher.dart';
import 'package:native_tavern/core/security/vault_service.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';
import 'package:path_provider/path_provider.dart';
import 'package:path/path.dart' as path;
import 'package:intl/intl.dart';
import 'package:shared_preferences/shared_preferences.dart';

/// Cloud provider type
enum CloudProvider { googleDrive, iCloud }

/// Media is optional and stored separately from the database backup.
enum CloudMediaCategory {
  characterImages,
  worldInfoImages,
  conversationImages,
  backgrounds,
  live2d,
}

class CloudBackupOptions {
  final Set<CloudMediaCategory> mediaCategories;

  const CloudBackupOptions({this.mediaCategories = const {}});

  bool includes(CloudMediaCategory category) =>
      mediaCategories.contains(category);

  Map<String, dynamic> toJson() => {
        'mediaCategories':
            mediaCategories.map((category) => category.name).toList(),
      };
}

class CloudBackupArtifacts {
  final File dataFile;
  final File? mediaFile;
  final int mediaFileCount;

  const CloudBackupArtifacts({
    required this.dataFile,
    this.mediaFile,
    this.mediaFileCount = 0,
  });
}

enum CloudBackupArtifactStage { scanningMedia, compressingMedia, writingData }

class CloudBackupArtifactProgress {
  final CloudBackupArtifactStage stage;
  final int processedFiles;
  final int? totalFiles;

  const CloudBackupArtifactProgress({
    required this.stage,
    this.processedFiles = 0,
    this.totalFiles,
  });
}

enum CloudBackupTransferPart { data, media }

class CloudMediaRestoreOutcome {
  final Map<String, dynamic> backupPackage;
  final int restoredFiles;
  final int skippedFiles;
  final String? warning;

  const CloudMediaRestoreOutcome({
    required this.backupPackage,
    this.restoredFiles = 0,
    this.skippedFiles = 0,
    this.warning,
  });
}

extension CloudProviderExtension on CloudProvider {
  String get displayName {
    switch (this) {
      case CloudProvider.googleDrive:
        return 'Google Drive';
      case CloudProvider.iCloud:
        return 'iCloud';
    }
  }

  String get icon {
    switch (this) {
      case CloudProvider.googleDrive:
        return 'google_drive';
      case CloudProvider.iCloud:
        return 'icloud';
    }
  }
}

/// Cloud backup status
enum CloudBackupStatus { idle, syncing, uploading, downloading, success, error }

/// Cloud backup info
class CloudBackupInfo {
  final String id;
  final String name;
  final int size;
  final DateTime createdAt;
  final CloudProvider provider;
  final String? remotePath;

  const CloudBackupInfo({
    required this.id,
    required this.name,
    required this.size,
    required this.createdAt,
    required this.provider,
    this.remotePath,
  });

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'size': size,
        'createdAt': createdAt.toIso8601String(),
        'provider': provider.name,
        'remotePath': remotePath,
      };

  factory CloudBackupInfo.fromJson(Map<String, dynamic> json) {
    return CloudBackupInfo(
      id: json['id'] as String,
      name: json['name'] as String,
      size: json['size'] as int,
      createdAt: DateTime.parse(json['createdAt'] as String),
      provider: CloudProvider.values.firstWhere(
        (p) => p.name == json['provider'],
        orElse: () => CloudProvider.googleDrive,
      ),
      remotePath: json['remotePath'] as String?,
    );
  }
}

/// Restore mode for database merge
enum RestoreMode {
  /// Replace all local data with backup data
  replace,

  /// Merge backup data with local data (keep both, newer wins for conflicts)
  merge,

  /// Skip existing items, only add new ones
  addNewOnly,
}

extension RestoreModeExtension on RestoreMode {
  String get displayName {
    switch (this) {
      case RestoreMode.replace:
        return 'Replace';
      case RestoreMode.merge:
        return 'Merge';
      case RestoreMode.addNewOnly:
        return 'Add New Only';
    }
  }

  String get description {
    switch (this) {
      case RestoreMode.replace:
        return 'Replace all local data with backup data';
      case RestoreMode.merge:
        return 'Merge backup with local data (newer wins for conflicts)';
      case RestoreMode.addNewOnly:
        return 'Only add new items from backup, keep all existing data';
    }
  }
}

/// Service for managing cloud backups (Google Drive and iCloud)
class CloudBackupService {
  /// Hard caps for media sidecar restore (R4 / R12).
  static const int defaultMaxMediaArchiveBytes = 256 * 1024 * 1024;
  static const int defaultMaxMediaEntries = 5000;
  static const int defaultMaxMediaEntryBytes = 64 * 1024 * 1024;
  static const int defaultMaxMediaTotalUncompressedBytes = 256 * 1024 * 1024;

  /// Singleton instance
  static final CloudBackupService instance = CloudBackupService._();

  CloudBackupService._({
    Future<Directory> Function()? documentsDirectoryProvider,
    int kdfIterations = VaultKeyDerivation.defaultIterations,
    BoundedZipLimits? mediaZipLimits,
  })  : _documentsDirectoryProvider =
            documentsDirectoryProvider ?? getApplicationDocumentsDirectory,
        _kdfIterations = kdfIterations,
        _mediaZipLimits = mediaZipLimits ??
            const BoundedZipLimits(
              maxCompressedBytes: defaultMaxMediaArchiveBytes,
              maxEntries: defaultMaxMediaEntries,
              maxEntryUncompressedBytes: defaultMaxMediaEntryBytes,
              maxTotalUncompressedBytes: defaultMaxMediaTotalUncompressedBytes,
            );

  factory CloudBackupService.forTesting({
    required Directory documentsDirectory,
    int kdfIterations = EncryptedBackupCrypto.minIterations,
    BoundedZipLimits? mediaZipLimits,
  }) {
    return CloudBackupService._(
      documentsDirectoryProvider: () async => documentsDirectory,
      kdfIterations: kdfIterations,
      mediaZipLimits: mediaZipLimits,
    );
  }

  final Future<Directory> Function() _documentsDirectoryProvider;
  final int _kdfIterations;
  final BoundedZipLimits _mediaZipLimits;
  String? lastMediaWarning;

  /// Get the cloud backups cache directory
  Future<Directory> getCloudCacheDirectory() async {
    final appDir = await _documentsDirectoryProvider();
    final cacheDir = Directory(
      path.join(appDir.path, 'NativeTavern', 'cloud_cache'),
    );
    if (!await cacheDir.exists()) {
      await cacheDir.create(recursive: true);
    }
    return cacheDir;
  }

  /// Get iCloud container directory (iOS/macOS only)
  Future<Directory?> getICloudDirectory() async {
    if (!Platform.isIOS && !Platform.isMacOS) {
      return null;
    }

    try {
      // On iOS/macOS, iCloud container is accessible via file system
      // The ubiquity container path pattern for our app

      if (Platform.isMacOS) {
        final homeDir = Platform.environment['HOME'] ?? '';

        // First try the app container path (sandboxed app)
        // This is where the app can write to, and it syncs with iCloud
        final containerPath =
            '/Users/${homeDir.split('/').last}/Library/Containers/com.miaomiaoxworld.nativetavern/Data/Library/Mobile Documents/iCloud~com~miaomiaoxworld~nativetavern/Documents';
        final containerDir = Directory(containerPath);

        print(
          'CloudBackupService: Checking container iCloud path: $containerPath',
        );

        if (await containerDir.exists()) {
          print('CloudBackupService: Container iCloud directory exists');
          return containerDir;
        }

        // Try creating the container path
        try {
          await containerDir.create(recursive: true);
          print('CloudBackupService: Created container iCloud directory');
          return containerDir;
        } catch (e) {
          print(
            'CloudBackupService: Failed to create container iCloud directory: $e',
          );
        }

        // Fallback: Try the system-level iCloud path (non-sandboxed or for reading)
        final systemICloudPath = path.join(
          homeDir,
          'Library',
          'Mobile Documents',
          'iCloud~com~miaomiaoxworld~nativetavern',
          'Documents',
        );
        final systemICloudDir = Directory(systemICloudPath);

        print(
          'CloudBackupService: Checking system iCloud path: $systemICloudPath',
        );

        if (await systemICloudDir.exists()) {
          print('CloudBackupService: System iCloud directory exists');
          return systemICloudDir;
        }

        // Try creating system-level path (will fail if iCloud container not configured)
        try {
          await systemICloudDir.create(recursive: true);
          print('CloudBackupService: Created system iCloud directory');
          return systemICloudDir;
        } catch (e) {
          print(
            'CloudBackupService: Failed to create system iCloud directory: $e',
          );
        }
      }

      if (Platform.isIOS) {
        // On iOS, we need to use FileManager to get the ubiquity container URL
        // For now, we'll try a similar path structure
        final appDir = await getApplicationDocumentsDirectory();

        // Check if we can access the iCloud container
        // The path on iOS is typically: /private/var/mobile/Library/Mobile Documents/iCloud~<container>/Documents
        // But we need to use the proper API to get this path

        // Try parent directory approach for iOS
        final parentDir = appDir.parent;
        final iCloudPath = path.join(
          parentDir.path,
          'Library',
          'Mobile Documents',
          'iCloud~com~miaomiaoxworld~nativetavern',
          'Documents',
        );
        final iCloudDir = Directory(iCloudPath);

        if (await iCloudDir.exists()) {
          return iCloudDir;
        }

        try {
          await iCloudDir.create(recursive: true);
          return iCloudDir;
        } catch (e) {
          print(
            'CloudBackupService: Failed to create iOS iCloud directory: $e',
          );
        }
      }

      // Fallback: Return null to indicate iCloud is not available
      // This is better than using a local directory that won't sync
      print('CloudBackupService: iCloud not available, returning null');
      return null;
    } catch (e) {
      print('CloudBackupService: Error getting iCloud directory: $e');
      return null;
    }
  }

  /// Check if Google Drive is available (requires auth)
  Future<bool> isGoogleDriveAvailable() async {
    // Google Drive integration requires OAuth setup
    // For now, we'll use file picker to let user select Google Drive folder
    return true;
  }

  /// Check if iCloud is available
  Future<bool> isICloudAvailable() async {
    if (!Platform.isIOS && !Platform.isMacOS) {
      return false;
    }

    final dir = await getICloudDirectory();
    return dir != null;
  }

  /// Get detailed iCloud status for debugging
  Future<Map<String, dynamic>> getICloudStatus() async {
    final result = <String, dynamic>{
      'available': false,
      'path': null,
      'isSystemICloud': false,
      'message': 'iCloud not available',
    };

    if (!Platform.isIOS && !Platform.isMacOS) {
      result['message'] = 'iCloud is only available on iOS and macOS';
      return result;
    }

    final dir = await getICloudDirectory();
    if (dir != null) {
      result['available'] = true;
      result['path'] = dir.path;

      // Check if it's the system-level iCloud path (truly syncs) or just container path
      final homeDir = Platform.environment['HOME'] ?? '';
      final systemPath = '$homeDir/Library/Mobile Documents';
      final systemICloudExists = await Directory(systemPath).exists();

      if (dir.path.contains('/Containers/')) {
        result['isSystemICloud'] = false;
        if (systemICloudExists) {
          result['message'] =
              'Using app container iCloud path (will sync to iCloud)';
        } else {
          result['message'] =
              'Warning: iCloud Drive may not be enabled in System Settings. Backup is saved locally but may not sync to cloud.';
        }
      } else {
        result['isSystemICloud'] = true;
        result['message'] = 'Using system iCloud Drive (syncs to cloud)';
      }
    }

    return result;
  }

  /// Create an encrypted backup file for cloud upload (R11).
  Future<File> createCloudBackupFile({
    required Map<String, dynamic> data,
    required CloudProvider provider,
    required String encryptionPassphrase,
    bool requireEncryption = true,
  }) async {
    final artifacts = await createCloudBackupArtifacts(
      data: data,
      provider: provider,
      encryptionPassphrase: encryptionPassphrase,
      requireEncryption: requireEncryption,
    );
    return artifacts.dataFile;
  }

  /// Creates the canonical AES-256-GCM encrypted JSON backup (`.ntb`) and,
  /// when media categories are selected, an AES-256-GCM encrypted media
  /// sidecar (`.ntm`) whose SHA-256 is stored inside the authenticated `.ntb`
  /// payload (R4 / R11).
  ///
  /// Plaintext cloud backup export is refused fail-closed.
  Future<CloudBackupArtifacts> createCloudBackupArtifacts({
    required Map<String, dynamic> data,
    required CloudProvider provider,
    CloudBackupOptions options = const CloudBackupOptions(),
    void Function(CloudBackupArtifactProgress progress)? onProgress,
    String? encryptionPassphrase,
    bool requireEncryption = true,
  }) async {
    final hasPassphrase =
        encryptionPassphrase != null && encryptionPassphrase.isNotEmpty;
    if (!requireEncryption) {
      throw ArgumentError.value(
        requireEncryption,
        'requireEncryption',
        'Unencrypted cloud backups are disabled for security.',
      );
    }
    if (!hasPassphrase) {
      throw ArgumentError.value(
        '<redacted>',
        'encryptionPassphrase',
        'A backup encryption passphrase is required for cloud backups.',
      );
    }
    final passErr = VaultKeyDerivation.validatePassphrase(encryptionPassphrase);
    if (passErr != null) {
      throw ArgumentError.value(
        '<redacted>',
        'encryptionPassphrase',
        'Backup passphrase does not meet security requirements: $passErr',
      );
    }

    lastMediaWarning = null;
    final cacheDir = await getCloudCacheDirectory();
    final timestamp = DateFormat('yyyy-MM-dd_HH-mm-ss').format(DateTime.now());
    final fileName =
        'NativeTavern_cloud_backup_$timestamp.ntb'; // .ntb = NativeTavern Backup
    final filePath = path.join(cacheDir.path, fileName);
    final documents = await _documentsDirectoryProvider();
    final nativeData = Directory(path.join(documents.path, 'NativeTavern'));
    File? mediaFile;
    var mediaFileCount = 0;
    String? mediaSha256;
    int? mediaEncryptedBytesLength;

    try {
      final media = await _createMediaSidecar(
        data: data,
        options: options,
        encryptionPassphrase: encryptionPassphrase,
        onProgress: onProgress,
        outputFile: File(
          path.join(
            cacheDir.path,
            '${path.basenameWithoutExtension(fileName)}.ntm',
          ),
        ),
      );
      mediaFile = media.$1;
      mediaFileCount = media.$2;
      mediaSha256 = media.$3;
      mediaEncryptedBytesLength = media.$4;
    } catch (error) {
      // The text backup is canonical and must remain usable by itself.
      if (kDebugMode) {
        debugPrint('CloudBackupService: Optional media backup failed: $error');
      }
      lastMediaWarning =
          'The data backup succeeded, but media preparation failed.';
    }

    onProgress?.call(
      const CloudBackupArtifactProgress(
        stage: CloudBackupArtifactStage.writingData,
      ),
    );

    // Create backup package with metadata (includes authenticated media SHA-256).
    final backupPackage = <String, dynamic>{
      'version': 2,
      'app': 'NativeTavern',
      'createdAt': DateTime.now().toIso8601String(),
      'provider': provider.name,
      'data': _sanitizeBackupData(data),
      'preferences': await _exportPreferences(),
      'textFiles': await _exportTextFiles(nativeData),
      'storageRoots': {
        'documents': documents.path,
        'nativeData': nativeData.path,
      },
      if (mediaFile != null && mediaSha256 != null)
        'media': {
          'fileName': path.basename(mediaFile.path),
          'optional': true,
          'encrypted': true,
          'sha256': mediaSha256,
          'size': mediaEncryptedBytesLength,
          'fileCount': mediaFileCount,
          ...options.toJson(),
        },
    };

    final serializedPayload = await EncryptedBackupCrypto.encryptJsonPayload(
      backupPackage,
      encryptionPassphrase,
      iterations: _kdfIterations,
    );

    final file = File(filePath);
    await file.writeAsString(serializedPayload, flush: true);

    return CloudBackupArtifacts(
      dataFile: file,
      mediaFile: mediaFile,
      mediaFileCount: mediaFileCount,
    );
  }

  /// Deletes temporary backup files created under `cloud_cache`.
  Future<void> cleanupArtifacts(CloudBackupArtifacts artifacts) async {
    await _deleteTemporaryCacheFile(artifacts.dataFile);
    if (artifacts.mediaFile != null) {
      await _deleteTemporaryCacheFile(artifacts.mediaFile!);
    }
  }

  Future<void> _deleteTemporaryCacheFile(File file) async {
    try {
      final cacheDir = await getCloudCacheDirectory();
      final normalizedCache = path.normalize(path.absolute(cacheDir.path));
      final normalizedFile = path.normalize(path.absolute(file.path));
      if (path.isWithin(normalizedCache, normalizedFile) &&
          await file.exists()) {
        await file.delete();
      }
    } catch (_) {
      // Best-effort cleanup of temporary backup files.
    }
  }

  /// Returns `true` if a decoded JSON backup map is an authenticated
  /// [EncryptedBackupCrypto] envelope rather than a plaintext backup package.
  static bool isEncryptedBackupMap(Map<String, dynamic> map) {
    return map['format'] == EncryptedBackupCrypto.envelopeFormat &&
        map['version'] is int &&
        map['kdf'] is String &&
        map['iterations'] is int &&
        map['salt'] is String &&
        map['nonce'] is String &&
        map['ciphertext'] is String;
  }

  /// Decrypts [rawPackage] as an authenticated [EncryptedBackupCrypto]
  /// envelope. Plaintext (non-envelope) backups are rejected fail-closed (R11).
  Future<Map<String, dynamic>> decryptBackupPackageIfNeeded(
    Map<String, dynamic> rawPackage, {
    String? passphrase,
  }) async {
    if (!isEncryptedBackupMap(rawPackage)) {
      throw const FormatException(
        'Unencrypted plaintext cloud backups are not accepted. Only encrypted Sanctum backups can be restored.',
      );
    }
    if (passphrase == null || passphrase.isEmpty) {
      throw const InvalidVaultPassphraseException(
        'This cloud backup is encrypted. Enter the backup passphrase to restore it.',
      );
    }
    return EncryptedBackupCrypto.decryptJsonPayload(
      jsonEncode(rawPackage),
      passphrase,
    );
  }

  Future<Map<String, dynamic>> _decodeBackupContent(
    String content, {
    String? decryptionPassphrase,
  }) async {
    if (!EncryptedBackupCrypto.isEncryptedBackupEnvelope(content)) {
      throw const FormatException(
        'Unencrypted plaintext cloud backups are not accepted. Only encrypted Sanctum backups can be restored.',
      );
    }
    if (decryptionPassphrase == null || decryptionPassphrase.isEmpty) {
      throw const InvalidVaultPassphraseException(
        'This cloud backup is encrypted. Enter the backup passphrase to restore it.',
      );
    }
    return EncryptedBackupCrypto.decryptJsonPayload(
      content,
      decryptionPassphrase,
    );
  }

  Future<(File?, int, String?, int?)> _createMediaSidecar({
    required Map<String, dynamic> data,
    required CloudBackupOptions options,
    required String encryptionPassphrase,
    required File outputFile,
    void Function(CloudBackupArtifactProgress progress)? onProgress,
  }) async {
    if (options.mediaCategories.isEmpty) return (null, 0, null, null);

    onProgress?.call(
      const CloudBackupArtifactProgress(
        stage: CloudBackupArtifactStage.scanningMedia,
      ),
    );

    final documents = await _documentsDirectoryProvider();
    final nativeData = Directory(path.join(documents.path, 'NativeTavern'));
    final discovered = <String, _CloudMediaSource>{};

    Future<void> addTree(
      CloudMediaCategory category,
      Directory directory, {
      bool imagesOnly = true,
    }) async {
      if (!options.includes(category) || !await directory.exists()) return;
      await for (final entity in directory.list(
        recursive: true,
        followLinks: false,
      )) {
        if (entity is! File) continue;
        final type = await FileSystemEntity.type(
          entity.path,
          followLinks: false,
        );
        if (type != FileSystemEntityType.file) continue;
        final extension = path.extension(entity.path).toLowerCase();
        if (imagesOnly && !_mediaExtensions.contains(extension)) continue;
        final source = _sourceForFile(entity, documents, nativeData, category);
        if (source != null) discovered[source.archivePath] = source;
      }
    }

    await addTree(
      CloudMediaCategory.characterImages,
      Directory(path.join(nativeData.path, 'avatars')),
    );
    await addTree(
      CloudMediaCategory.characterImages,
      Directory(path.join(nativeData.path, 'sprites')),
      imagesOnly: false,
    );
    await addTree(
      CloudMediaCategory.conversationImages,
      Directory(path.join(nativeData.path, 'attachments')),
    );
    await addTree(
      CloudMediaCategory.conversationImages,
      Directory(path.join(nativeData.path, 'moments')),
    );
    await addTree(
      CloudMediaCategory.conversationImages,
      Directory(path.join(documents.path, 'chat_images')),
    );
    await addTree(
      CloudMediaCategory.backgrounds,
      Directory(path.join(nativeData.path, 'backgrounds')),
    );
    await addTree(
      CloudMediaCategory.live2d,
      Directory(path.join(nativeData.path, 'live2d_models')),
      imagesOnly: false,
    );

    if (options.includes(CloudMediaCategory.worldInfoImages)) {
      final characters = data['characters'];
      final worldData = {
        'worldInfos': data['worldInfos'],
        'worldInfoEntries': data['worldInfoEntries'],
        if (characters is Map)
          'embeddedCharacterBooks': [
            for (final character in characters.values)
              if (character is Map) character['characterBookJson'],
          ],
      };
      for (final candidate in _findLocalImagePaths(worldData)) {
        final file = File(candidate);
        if (!await file.exists()) continue;
        final source = _sourceForFile(
          file,
          documents,
          nativeData,
          CloudMediaCategory.worldInfoImages,
        );
        if (source != null) discovered[source.archivePath] = source;
      }
    }

    if (discovered.isEmpty) return (null, 0, null, null);

    final archive = Archive();
    final entries = <Map<String, dynamic>>[];
    var processedFiles = 0;
    onProgress?.call(
      CloudBackupArtifactProgress(
        stage: CloudBackupArtifactStage.compressingMedia,
        totalFiles: discovered.length,
      ),
    );
    for (final source in discovered.values) {
      // H8: Decrypt vault-encrypted local media before packing into the
      // passphrase-encrypted .ntm archive so backups stay portable across
      // devices whose local vault_media_key_v1 differs.
      final bytes = await VaultMediaCipher.instance.readFile(source.file);
      archive.addFile(ArchiveFile(source.archivePath, bytes.length, bytes));
      entries.add({
        'archivePath': source.archivePath,
        'storageRoot': source.storageRoot,
        'relativePath': source.relativePath,
        'category': source.category.name,
        'size': bytes.length,
        'sha256': sha256.convert(bytes).toString(),
      });
      processedFiles++;
      onProgress?.call(
        CloudBackupArtifactProgress(
          stage: CloudBackupArtifactStage.compressingMedia,
          processedFiles: processedFiles,
          totalFiles: discovered.length,
        ),
      );
    }
    final manifest = utf8.encode(
      jsonEncode({
        'version': 1,
        'app': 'NativeTavern',
        'files': entries,
      }),
    );
    archive.addFile(ArchiveFile('manifest.json', manifest.length, manifest));
    final encoded = ZipEncoder().encode(archive);
    final encryptedSidecarBytes =
        await EncryptedBackupCrypto.encryptBytesPayload(
      Uint8List.fromList(encoded),
      encryptionPassphrase,
      iterations: _kdfIterations,
    );
    final sidecarSha256 = sha256.convert(encryptedSidecarBytes).toString();
    await outputFile.writeAsBytes(encryptedSidecarBytes, flush: true);
    return (
      outputFile,
      entries.length,
      sidecarSha256,
      encryptedSidecarBytes.length,
    );
  }

  _CloudMediaSource? _sourceForFile(
    File file,
    Directory documents,
    Directory nativeData,
    CloudMediaCategory category,
  ) {
    final normalizedFile = path.normalize(path.absolute(file.path));
    final normalizedNative = path.normalize(path.absolute(nativeData.path));
    final normalizedDocuments = path.normalize(path.absolute(documents.path));
    final (root, rootName) = path.isWithin(normalizedNative, normalizedFile)
        ? (normalizedNative, 'nativeData')
        : path.isWithin(normalizedDocuments, normalizedFile)
            ? (normalizedDocuments, 'documents')
            : ('', '');
    if (root.isEmpty) return null;
    final relative = path.relative(normalizedFile, from: root);
    if (!_isSafeRelativePath(relative)) return null;
    return _CloudMediaSource(
      file: file,
      storageRoot: rootName,
      relativePath: relative,
      archivePath: ['files', rootName, ...path.split(relative)].join('/'),
      category: category,
    );
  }

  Iterable<String> _findLocalImagePaths(Object? value) sync* {
    if (value is Map) {
      for (final nested in value.values) {
        yield* _findLocalImagePaths(nested);
      }
    } else if (value is Iterable) {
      for (final nested in value) {
        yield* _findLocalImagePaths(nested);
      }
    } else if (value is String) {
      final extension =
          path.extension(Uri.tryParse(value)?.path ?? value).toLowerCase();
      if (_mediaExtensions.contains(extension) && path.isAbsolute(value)) {
        yield value;
      }
      final trimmed = value.trimLeft();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          yield* _findLocalImagePaths(jsonDecode(value));
        } catch (_) {
          // Free-form world book text is not necessarily JSON.
        }
      }
    }
  }

  static const _mediaExtensions = {
    '.png',
    '.jpg',
    '.jpeg',
    '.gif',
    '.webp',
    '.bmp',
    '.heic',
    '.avif',
  };

  static const _live2dMediaExtensions = {
    '.json',
    '.moc3',
    '.skel',
    '.atlas',
    '.png',
    '.jpg',
    '.jpeg',
    '.webp',
    '.bmp',
    '.wav',
    '.mp3',
    '.ogg',
    '.m4a',
    '.txt',
    '.md',
  };

  static const _nativeImageOnlyDirectories = {
    'avatars',
    'attachments',
    'moments',
    'backgrounds',
    'worlds',
  };

  /// Strict target path + extension allowlist for media sidecar restore (R4).
  /// Never allows writing root files, `vault.sqlite`, `vault_meta.json`,
  /// `database.sqlite`, `mcp/settings.json`, `audit/`, or database/pref files.
  @visibleForTesting
  static bool isAllowedMediaRestoreTarget({
    required String storageRoot,
    required String relativePath,
  }) {
    if (relativePath != relativePath.trim()) {
      return false;
    }
    final normalizedSlashes = relativePath.replaceAll('\\', '/');
    if (normalizedSlashes.isEmpty ||
        normalizedSlashes.startsWith('/') ||
        RegExp(r'^[a-zA-Z]:/').hasMatch(normalizedSlashes) ||
        normalizedSlashes.contains('\u0000')) {
      return false;
    }
    final segments = normalizedSlashes.split('/');
    if (segments.length < 2 ||
        segments.any((s) => s.isEmpty || s == '.' || s == '..')) {
      return false;
    }
    final topDir = segments.first;
    final fileName = segments.last.toLowerCase();
    if (fileName.startsWith('.')) return false;
    final ext = path.posix.extension(fileName).toLowerCase();
    if (ext.isEmpty) return false;

    if (storageRoot == 'documents') {
      return topDir == 'chat_images' && _mediaExtensions.contains(ext);
    }
    if (storageRoot == 'nativeData') {
      if (_nativeImageOnlyDirectories.contains(topDir)) {
        return _mediaExtensions.contains(ext);
      }
      if (topDir == 'sprites') {
        return _mediaExtensions.contains(ext) || ext == '.json';
      }
      if (topDir == 'live2d_models') {
        return _live2dMediaExtensions.contains(ext);
      }
    }
    return false;
  }

  /// Explicit allowlist of non-secret preference keys permitted in cloud
  /// backup export and restore (S2). Unknown keys, provider/credential
  /// settings, prompt-manager configs, and regex scripts are excluded.
  @visibleForTesting
  static const Set<String> allowedPreferenceKeys = <String>{
    'locale',
    'app_locale',
    'active_theme_id',
    'custom_themes',
    'app_settings',
    'global_chat_background',
    'sprite_settings',
    'tokenizer_settings',
    'cfg_scale_settings',
    'logit_bias_settings',
    'logprobs_settings',
    'data_bank_context_settings',
  };

  /// Explicit allowlist of non-secret preference key prefixes permitted in
  /// cloud backup export and restore (S2).
  @visibleForTesting
  static const List<String> allowedPreferenceKeyPrefixes = <String>[
    'character_background_',
    'chat_cfg_settings_',
    'rpg.mode.enabled.',
  ];

  /// Returns `true` only when [key] is explicitly allowlisted as a safe,
  /// non-secret preference key.
  static bool isAllowedPreferenceKey(String key) {
    if (allowedPreferenceKeys.contains(key)) {
      return true;
    }
    for (final prefix in allowedPreferenceKeyPrefixes) {
      if (key.startsWith(prefix)) {
        return true;
      }
    }
    return false;
  }

  Future<Map<String, dynamic>> _exportPreferences() async {
    final preferences = await SharedPreferences.getInstance();
    final result = <String, dynamic>{};
    for (final key in preferences.getKeys()) {
      if (!isAllowedPreferenceKey(key)) {
        continue;
      }
      final value = preferences.get(key);
      if (value is String) {
        result[key] = _sanitizeEncodedString(value);
      } else if (value is bool || value is int || value is double) {
        result[key] = value;
      } else if (value is List<String>) {
        result[key] = value;
      }
    }
    return result;
  }

  Future<Map<String, String>> _exportTextFiles(Directory nativeData) async {
    final result = <String, String>{};
    final worldRuntime = File(path.join(nativeData.path, 'world_runtime.json'));
    if (await worldRuntime.exists()) {
      result['world_runtime.json'] =
          _sanitizeEncodedString(await worldRuntime.readAsString());
    }
    final sprites = Directory(path.join(nativeData.path, 'sprites'));
    if (await sprites.exists()) {
      await for (final entity
          in sprites.list(recursive: true, followLinks: false)) {
        if (entity is! File ||
            path.basename(entity.path) != 'sprite_pack.json') {
          continue;
        }
        final relative = path.relative(entity.path, from: nativeData.path);
        if (_isSafeRelativePath(relative)) {
          result[relative] =
              _sanitizeEncodedString(await entity.readAsString());
        }
      }
    }
    return result;
  }

  static const Set<String> _explicitCredentialFields = <String>{
    'apikey',
    'accesstoken',
    'refreshtoken',
    'authtoken',
    'authorization',
    'privatekey',
    'customheaders',
  };

  /// Targeted secret scrubbing for backup data maps (R25): redacts credentials
  /// from `llmConfigs` and provider/API configuration keys without altering
  /// user character cards, world info, or RPG JSON fields containing ordinary
  /// words like "secret", "password", or "cookie".
  Map<String, dynamic> _sanitizeBackupData(Map<String, dynamic> data) {
    final sanitized = <String, dynamic>{};
    for (final entry in data.entries) {
      final key = entry.key;
      final value = entry.value;
      if (key == 'llmConfigs' || key == 'globalStates') {
        sanitized[key] = _stripCredentialFieldsDeep(value);
      } else {
        sanitized[key] = value;
      }
    }
    return sanitized;
  }

  Object? _stripCredentialFieldsDeep(Object? value) {
    if (value is Map) {
      return <String, dynamic>{
        for (final entry in value.entries)
          if (!_isExplicitCredentialKey(entry.key.toString()))
            entry.key.toString(): _stripCredentialFieldsDeep(entry.value),
      };
    }
    if (value is List) {
      return value.map(_stripCredentialFieldsDeep).toList();
    }
    if (value is String) {
      final trimmed = value.trimLeft();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          return jsonEncode(_stripCredentialFieldsDeep(jsonDecode(value)));
        } catch (_) {
          return value;
        }
      }
    }
    return value;
  }

  bool _isExplicitCredentialKey(String name) {
    final normalized = name.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');
    return _explicitCredentialFields.contains(normalized);
  }

  String _sanitizeEncodedString(String value) {
    final trimmed = value.trimLeft();
    if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return value;
    try {
      return jsonEncode(_stripCredentialFieldsDeep(jsonDecode(value)));
    } catch (_) {
      return value;
    }
  }

  /// Sanitizes a restored `sprites/<characterId>/sprite_pack.json` payload so
  /// no sprite entry can reference paths outside [characterSpritesDir], use
  /// traversal (`..`), or point to non-image / arbitrary absolute paths (S4).
  @visibleForTesting
  static String sanitizeSpritePackJson(
    String rawJson, {
    required Directory characterSpritesDir,
  }) {
    final decoded = jsonDecode(rawJson);
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Sprite pack JSON must be a JSON object');
    }
    final sanitized = Map<String, dynamic>.from(decoded);
    final normalizedSpritesDir =
        path.normalize(path.absolute(characterSpritesDir.path));
    final rawSprites = sanitized['sprites'];
    if (rawSprites is Map) {
      final cleanedSprites = <String, dynamic>{};
      for (final entry in rawSprites.entries) {
        final spriteKey = entry.key.toString();
        final spriteVal = entry.value;
        if (spriteVal is! Map) continue;
        final imagePath = spriteVal['imagePath'];
        if (imagePath is! String) continue;
        final safeImagePath = _sanitizeSpriteImagePath(
          imagePath,
          normalizedSpritesDir: normalizedSpritesDir,
        );
        if (safeImagePath == null) continue;
        cleanedSprites[spriteKey] = <String, dynamic>{
          ...Map<String, dynamic>.from(spriteVal),
          'imagePath': safeImagePath,
        };
      }
      sanitized['sprites'] = cleanedSprites;
    }
    return jsonEncode(sanitized);
  }

  static String? _sanitizeSpriteImagePath(
    String rawImagePath, {
    required String normalizedSpritesDir,
  }) {
    final trimmed = rawImagePath.trim();
    if (trimmed.isEmpty || trimmed.contains('\u0000')) return null;
    final forwardSlashes = trimmed.replaceAll('\\', '/');
    final segments = forwardSlashes.split('/');
    if (segments.any((s) => s == '..')) return null;

    final looksLikeAbsolutePosix = forwardSlashes.startsWith('/');
    final looksLikeAbsoluteWindows =
        RegExp(r'^[a-zA-Z]:/').hasMatch(forwardSlashes);
    final isAbsolute = path.isAbsolute(trimmed) ||
        looksLikeAbsolutePosix ||
        looksLikeAbsoluteWindows;

    final String resolved;
    if (isAbsolute) {
      resolved = path.normalize(trimmed);
    } else {
      if (segments.any((s) => s.isEmpty || s == '.')) return null;
      resolved = path.normalize(path.join(normalizedSpritesDir, trimmed));
    }

    if (!path.isWithin(normalizedSpritesDir, resolved)) {
      return null;
    }
    final baseName = path.basename(resolved).toLowerCase();
    if (baseName.isEmpty ||
        baseName.startsWith('.') ||
        baseName == 'sprite_pack.json') {
      return null;
    }
    final ext = path.extension(baseName).toLowerCase();
    if (!_mediaExtensions.contains(ext)) {
      return null;
    }
    return resolved;
  }

  /// Restores non-database text state honoring [mode] (S2, S4).
  ///
  /// - In [ImportMode.addNewOnly], existing local preferences and text files
  ///   are never overwritten.
  /// - In all modes, preferences are filtered through [isAllowedPreferenceKey],
  ///   `app_settings` is sanitized via [DatabaseBackupService.sanitizeAppSettingsMap],
  ///   chat background remote URLs are stripped, and `sprite_pack.json` entries
  ///   escaping the character's sprites directory are dropped.
  /// - Failures are reported on the package and do not prevent the database
  ///   restore callback from running.
  Future<Map<String, dynamic>> restoreTextState(
    Map<String, dynamic> backupPackage, {
    ImportMode mode = ImportMode.merge,
  }) async {
    final documents = await _documentsDirectoryProvider();
    final nativeData = Directory(path.join(documents.path, 'NativeTavern'));
    final normalizedNativeData = path.normalize(path.absolute(nativeData.path));
    final replacements = _storageRootReplacements(
      backupPackage,
      documents,
      nativeData,
    );
    final rewritten = Map<String, dynamic>.from(
      _replacePaths(backupPackage, replacements) as Map,
    );
    var failures = 0;
    final preferencesData = rewritten['preferences'];
    if (preferencesData is Map) {
      try {
        final preferences = await SharedPreferences.getInstance();
        for (final entry in preferencesData.entries) {
          final key = entry.key.toString();
          if (!isAllowedPreferenceKey(key)) {
            continue;
          }
          if (mode == ImportMode.addNewOnly && preferences.containsKey(key)) {
            continue;
          }

          Object? value = entry.value;
          if (key == 'app_settings') {
            if (value is! String) {
              failures++;
              continue;
            }
            try {
              final decoded = jsonDecode(value);
              if (decoded is! Map<String, dynamic>) {
                failures++;
                continue;
              }
              Map<String, dynamic>? existingAppSettings;
              final existingRaw = preferences.getString(key);
              if (existingRaw != null && existingRaw.isNotEmpty) {
                try {
                  final decodedExisting = jsonDecode(existingRaw);
                  if (decodedExisting is Map<String, dynamic>) {
                    existingAppSettings = decodedExisting;
                  }
                } catch (_) {}
              }
              value = jsonEncode(
                DatabaseBackupService.sanitizeAppSettingsMap(
                  incoming: decoded,
                  existing: existingAppSettings,
                ),
              );
            } catch (_) {
              failures++;
              continue;
            }
          } else if (key == 'global_chat_background' ||
              key.startsWith('character_background_')) {
            if (value is! String) {
              failures++;
              continue;
            }
            final sanitizedBg =
                DatabaseBackupService.sanitizeChatBackgroundJson(value);
            if (sanitizedBg == null) {
              failures++;
              continue;
            }
            value = sanitizedBg;
          }

          final saved = switch (value) {
            String() => await preferences.setString(key, value),
            bool() => await preferences.setBool(key, value),
            int() => await preferences.setInt(key, value),
            double() => await preferences.setDouble(key, value),
            List() when value.every((item) => item is String) =>
              await preferences.setStringList(key, value.cast<String>()),
            _ => true,
          };
          if (!saved) failures++;
        }
      } catch (_) {
        failures++;
      }
    }

    final textFiles = rewritten['textFiles'];
    if (textFiles is Map) {
      for (final entry in textFiles.entries) {
        try {
          final relative = entry.key.toString();
          if (!_isAllowedTextFile(relative) || entry.value is! String) {
            throw const FormatException('Unsupported text backup path');
          }
          final targetPath =
              path.normalize(path.join(normalizedNativeData, relative));
          if (!path.isWithin(normalizedNativeData, targetPath)) {
            throw const FormatException('Text backup path escapes app data');
          }
          final file = File(targetPath);
          if (mode == ImportMode.addNewOnly && await file.exists()) {
            continue;
          }
          var contentToWrite = entry.value as String;
          if (path.basename(targetPath).toLowerCase() == 'sprite_pack.json') {
            contentToWrite = sanitizeSpritePackJson(
              contentToWrite,
              characterSpritesDir: file.parent,
            );
          }
          await file.parent.create(recursive: true);
          await file.writeAsString(contentToWrite, flush: true);
        } catch (_) {
          failures++;
        }
      }
    }
    if (failures > 0) {
      rewritten['_textRestoreWarning'] =
          '$failures text settings or files could not be restored.';
    }
    return rewritten;
  }

  Future<Map<String, dynamic>> restoreTextStateSafely(
    Map<String, dynamic> backupPackage, {
    ImportMode mode = ImportMode.merge,
  }) async {
    try {
      return await restoreTextState(backupPackage, mode: mode);
    } catch (error) {
      return {
        ...backupPackage,
        '_textRestoreWarning': 'Text settings restore failed: $error',
      };
    }
  }

  bool _isAllowedTextFile(String relative) {
    if (!_isSafeRelativePath(relative)) return false;
    final normalizedSlashes = relative.replaceAll('\\', '/');
    if (normalizedSlashes == 'world_runtime.json') return true;
    final segments = normalizedSlashes.split('/');
    // Only allow sprites/<characterId>/sprite_pack.json (exact depth 3).
    return segments.length == 3 &&
        segments[0] == 'sprites' &&
        segments[1].isNotEmpty &&
        segments[1] != '.' &&
        segments[1] != '..' &&
        segments[2] == 'sprite_pack.json';
  }

  Map<String, String> _storageRootReplacements(
    Map<String, dynamic> backupPackage,
    Directory documents,
    Directory nativeData,
  ) {
    final roots = backupPackage['storageRoots'];
    if (roots is! Map) return {};
    final entries = <MapEntry<String, String>>[];
    void addRoot(Object? rawOld, String target) {
      if (rawOld is! String || !_isSafeStorageRoot(rawOld)) return;
      final trimmed = rawOld.trim().replaceAll(RegExp(r'[/\\]+$'), '');
      final normalizedTarget = path.normalize(target);
      entries.add(MapEntry<String, String>(trimmed, normalizedTarget));
      final normalizedOld = path.normalize(trimmed);
      if (normalizedOld != trimmed) {
        entries.add(MapEntry<String, String>(normalizedOld, normalizedTarget));
      }
    }

    // Add more-specific nativeData before documents, and sort longest-first so
    // prefix replacements never partially clobber nested paths.
    addRoot(roots['nativeData'], nativeData.path);
    addRoot(roots['documents'], documents.path);
    entries.sort((a, b) => b.key.length.compareTo(a.key.length));
    return Map<String, String>.fromEntries(entries);
  }

  static bool _isSafeStorageRoot(String rawPath) {
    final trimmed = rawPath.trim();
    if (trimmed.isEmpty || trimmed.contains('\u0000')) return false;
    final forward = trimmed.replaceAll('\\', '/');
    final isPosixAbs = forward.startsWith('/');
    final isWinAbs = RegExp(r'^[a-zA-Z]:/').hasMatch(forward);
    if (!isPosixAbs && !isWinAbs && !path.isAbsolute(trimmed)) return false;
    final segments =
        forward.split('/').where((s) => s.isNotEmpty).toList(growable: false);
    if (segments.any((s) => s == '..')) return false;
    // Require at least two path components beyond root/drive so trivial roots
    // like "/" or "C:/" cannot rewrite arbitrary strings.
    final effectiveCount = isWinAbs ? segments.length - 1 : segments.length;
    return effectiveCount >= 2;
  }

  /// Upload backup to iCloud
  Future<CloudBackupInfo?> uploadToICloud({
    required File backupFile,
    File? mediaFile,
    void Function(double progress)? onProgress,
    void Function(CloudBackupTransferPart part)? onPartChanged,
    bool deleteLocalTempFiles = true,
  }) async {
    final iCloudDir = await getICloudDirectory();
    if (iCloudDir == null) {
      throw Exception('iCloud is not available');
    }

    // Log iCloud status
    final status = await getICloudStatus();
    print('CloudBackupService: iCloud status: ${status['message']}');
    print('CloudBackupService: Backup path: ${iCloudDir.path}');

    try {
      onPartChanged?.call(CloudBackupTransferPart.data);
      onProgress?.call(0.0);

      final fileName = path.basename(backupFile.path);
      final targetPath = path.join(iCloudDir.path, fileName);

      // Copy file to iCloud directory
      final targetFile = await backupFile.copy(targetPath);

      if (mediaFile != null) {
        try {
          onPartChanged?.call(CloudBackupTransferPart.media);
          await mediaFile.copy(
            path.join(iCloudDir.path, path.basename(mediaFile.path)),
          );
        } catch (error) {
          // The data file has already succeeded and remains a valid backup.
          print(
            'CloudBackupService: Optional iCloud media upload failed: $error',
          );
          lastMediaWarning =
              'The data backup succeeded, but media upload failed.';
        }
      }

      onProgress?.call(1.0);

      print('CloudBackupService: Backup saved to: $targetPath');
      print(
        'CloudBackupService: File size: ${await targetFile.length()} bytes',
      );

      final stat = await targetFile.stat();
      return CloudBackupInfo(
        id: DateTime.now().millisecondsSinceEpoch.toString(),
        name: fileName,
        size: stat.size,
        createdAt: DateTime.now(),
        provider: CloudProvider.iCloud,
        remotePath: targetPath,
      );
    } catch (e) {
      print('CloudBackupService: Failed to upload to iCloud: $e');
      rethrow;
    } finally {
      if (deleteLocalTempFiles) {
        await _deleteTemporaryCacheFile(backupFile);
        if (mediaFile != null) {
          await _deleteTemporaryCacheFile(mediaFile);
        }
      }
    }
  }

  /// List backups from iCloud
  Future<List<CloudBackupInfo>> listICloudBackups() async {
    final iCloudDir = await getICloudDirectory();
    if (iCloudDir == null) {
      return [];
    }

    final backups = <CloudBackupInfo>[];

    try {
      await for (final entity in iCloudDir.list()) {
        if (entity is File &&
            (entity.path.endsWith('.ntb') ||
                entity.path.endsWith('.ntb.enc'))) {
          final stat = await entity.stat();
          final fileName = path.basename(entity.path);

          backups.add(
            CloudBackupInfo(
              id: fileName.hashCode.toString(),
              name: fileName,
              size: stat.size,
              createdAt: stat.modified,
              provider: CloudProvider.iCloud,
              remotePath: entity.path,
            ),
          );
        }
      }
    } catch (e) {
      print('CloudBackupService: Error listing iCloud backups: $e');
    }

    // Sort by date, newest first
    backups.sort((a, b) => b.createdAt.compareTo(a.createdAt));
    return backups;
  }

  /// Download and decrypt backup from iCloud without mutating local
  /// preferences or text state (S2). Callers must invoke
  /// [restoreTextStateSafely] with the user's chosen [ImportMode] after
  /// confirmation.
  Future<Map<String, dynamic>> downloadFromICloud({
    required CloudBackupInfo backup,
    String? decryptionPassphrase,
    bool restoreMedia = true,
    void Function(double progress)? onProgress,
    void Function(CloudBackupTransferPart part)? onPartChanged,
    void Function(int processed, int total)? onMediaProgress,
  }) async {
    if (backup.remotePath == null) {
      throw Exception('Backup remote path is null');
    }

    onPartChanged?.call(CloudBackupTransferPart.data);
    onProgress?.call(0.0);

    final file = File(backup.remotePath!);
    if (!await file.exists()) {
      throw Exception('Backup file not found');
    }

    final content = await file.readAsString();
    var data = await _decodeBackupContent(
      content,
      decryptionPassphrase: decryptionPassphrase,
    );
    onProgress?.call(0.5);

    if (restoreMedia) {
      data = await restoreICloudMediaIfPresent(
        backup: backup,
        backupPackage: data,
        decryptionPassphrase: decryptionPassphrase,
        onPartChanged: onPartChanged,
        onMediaProgress: onMediaProgress,
      );
    }

    onProgress?.call(1.0);

    return data;
  }

  /// Restores the companion encrypted `.ntm` media sidecar next to an iCloud
  /// `.ntb` backup when present.
  Future<Map<String, dynamic>> restoreICloudMediaIfPresent({
    required CloudBackupInfo backup,
    required Map<String, dynamic> backupPackage,
    String? decryptionPassphrase,
    void Function(CloudBackupTransferPart part)? onPartChanged,
    void Function(int processed, int total)? onMediaProgress,
  }) async {
    var data = Map<String, dynamic>.from(backupPackage);
    final remotePath = backup.remotePath;
    if (remotePath == null) return data;
    final mediaName = _mediaFileName(data);
    if (mediaName == null) return data;

    onPartChanged?.call(CloudBackupTransferPart.media);
    final file = File(remotePath);
    final mediaFile = File(path.join(file.parent.path, mediaName));
    if (await mediaFile.exists()) {
      final outcome = await restoreMediaFile(
        backupPackage: data,
        mediaFile: mediaFile,
        decryptionPassphrase: decryptionPassphrase,
        onProgress: onMediaProgress,
      );
      data = outcome.backupPackage;
      data['_mediaRestoredFiles'] = outcome.restoredFiles;
      data['_mediaSkippedFiles'] = outcome.skippedFiles;
      if (outcome.warning != null) {
        data['_mediaRestoreWarning'] = outcome.warning;
      }
    } else {
      data['_mediaRestoreWarning'] = 'Optional media backup was not found.';
    }
    return data;
  }

  /// Delete backup from iCloud
  Future<void> deleteICloudBackup(CloudBackupInfo backup) async {
    if (backup.remotePath == null) {
      return;
    }

    final file = File(backup.remotePath!);
    if (await file.exists()) {
      final base = path.basename(file.path);
      if (base.endsWith('.ntb')) {
        final mediaName = '${base.substring(0, base.length - 4)}.ntm';
        final mediaFile = File(path.join(file.parent.path, mediaName));
        if (await mediaFile.exists()) {
          await mediaFile.delete();
        }
      }
      await file.delete();
    }
  }

  /// Export encrypted backup file for Google Drive (user will use file picker)
  Future<File> exportForGoogleDrive({
    required Map<String, dynamic> data,
    CloudBackupOptions options = const CloudBackupOptions(),
    required String encryptionPassphrase,
    bool requireEncryption = true,
  }) async {
    final artifacts = await createCloudBackupArtifacts(
      data: data,
      provider: CloudProvider.googleDrive,
      options: options,
      encryptionPassphrase: encryptionPassphrase,
      requireEncryption: requireEncryption,
    );
    return artifacts.dataFile;
  }

  /// Decrypts an encrypted backup file (for Google Drive / local file import)
  /// without mutating local preferences or text state (S2). Callers must invoke
  /// [restoreTextStateSafely] with the user's chosen [ImportMode] after
  /// confirmation.
  Future<Map<String, dynamic>> importFromFile(
    File file, {
    File? mediaFile,
    String? decryptionPassphrase,
    bool restoreMedia = true,
  }) async {
    final contentBytes = await BoundedZipReader.readFileWithCap(
      file,
      maxBytes: EncryptedBackupCrypto.maxJsonEnvelopeBytes,
      label: 'backup file',
    );
    final content = utf8.decode(contentBytes);
    var data = await _decodeBackupContent(
      content,
      decryptionPassphrase: decryptionPassphrase,
    );

    // Validate backup format
    if (data['app'] != 'NativeTavern') {
      throw Exception('Invalid backup file: not a Sanctum backup');
    }

    if (!restoreMedia) return data;
    final mediaName = _mediaFileName(data);
    if (mediaName == null) return data;
    final resolvedMediaFile =
        mediaFile ?? File(path.join(file.parent.path, mediaName));
    if (!await resolvedMediaFile.exists()) {
      data['_mediaRestoreWarning'] = 'Optional media backup was not found.';
      return data;
    }
    final outcome = await restoreMediaFile(
      backupPackage: data,
      mediaFile: resolvedMediaFile,
      decryptionPassphrase: decryptionPassphrase,
    );
    outcome.backupPackage['_mediaRestoredFiles'] = outcome.restoredFiles;
    outcome.backupPackage['_mediaSkippedFiles'] = outcome.skippedFiles;
    if (outcome.warning != null) {
      outcome.backupPackage['_mediaRestoreWarning'] = outcome.warning;
    }
    return outcome.backupPackage;
  }

  String? _mediaFileName(Map<String, dynamic> backupPackage) {
    final media = backupPackage['media'];
    if (media is! Map) return null;
    final fileName = media['fileName'];
    if (fileName is! String || path.basename(fileName) != fileName) return null;
    return fileName.endsWith('.ntm') ? fileName : null;
  }

  Future<CloudMediaRestoreOutcome> restoreMediaFile({
    required Map<String, dynamic> backupPackage,
    required File mediaFile,
    String? decryptionPassphrase,
    void Function(int processed, int total)? onProgress,
  }) async {
    try {
      final bytes = await BoundedZipReader.readFileWithCap(
        mediaFile,
        maxBytes: EncryptedBackupCrypto.maxMediaEnvelopeBytes,
        label: 'media backup file',
      );
      return await restoreMediaBytes(
        backupPackage: backupPackage,
        bytes: bytes,
        decryptionPassphrase: decryptionPassphrase,
        onProgress: onProgress,
      );
    } catch (error) {
      return CloudMediaRestoreOutcome(
        backupPackage: backupPackage,
        warning: 'Media restore failed: $error',
      );
    }
  }

  Future<CloudMediaRestoreOutcome> restoreMediaBytesSafely({
    required Map<String, dynamic> backupPackage,
    required List<int> bytes,
    String? decryptionPassphrase,
    void Function(int processed, int total)? onProgress,
  }) async {
    try {
      return await restoreMediaBytes(
        backupPackage: backupPackage,
        bytes: bytes,
        decryptionPassphrase: decryptionPassphrase,
        onProgress: onProgress,
      );
    } catch (error) {
      return CloudMediaRestoreOutcome(
        backupPackage: backupPackage,
        warning: 'Media restore failed: $error',
      );
    }
  }

  Future<CloudMediaRestoreOutcome> restoreMediaBytes({
    required Map<String, dynamic> backupPackage,
    required List<int> bytes,
    String? decryptionPassphrase,
    void Function(int processed, int total)? onProgress,
  }) async {
    final rawBytes =
        bytes is Uint8List ? bytes : Uint8List.fromList(bytes);

    // 1. Verify authenticated sidecar SHA-256 stored inside the encrypted .ntb (R4).
    final mediaMeta = backupPackage['media'];
    final expectedSidecarHash =
        mediaMeta is Map ? mediaMeta['sha256']?.toString() : null;
    if (expectedSidecarHash == null || expectedSidecarHash.isEmpty) {
      throw const FormatException(
        'Backup metadata is missing the authenticated media sidecar SHA-256 hash.',
      );
    }
    final actualSidecarHash = sha256.convert(rawBytes).toString();
    if (actualSidecarHash != expectedSidecarHash.toLowerCase()) {
      throw const FormatException(
        'Media sidecar SHA-256 does not match the authenticated backup metadata.',
      );
    }

    // 2. Decrypt the authenticated media sidecar envelope (reject plaintext ZIPs) (R4).
    if (decryptionPassphrase == null || decryptionPassphrase.isEmpty) {
      throw const InvalidVaultPassphraseException(
        'A backup passphrase is required to decrypt the media sidecar.',
      );
    }
    final decryptedZipBytes = await EncryptedBackupCrypto.decryptBytesPayload(
      rawBytes,
      decryptionPassphrase,
      maxEnvelopeBytes: EncryptedBackupCrypto.maxMediaEnvelopeBytes,
    );

    // 3. Stream-inflate with hard entry count, per-entry, and total byte caps
    //    ignoring untrusted ZIP header sizes (R4 / R12).
    final documents = await _documentsDirectoryProvider();
    final nativeData = Directory(path.join(documents.path, 'NativeTavern'));
    final decodedEntries = BoundedZipReader.decodeZipBytesBounded(
      decryptedZipBytes,
      limits: _mediaZipLimits,
      verifyCrc: true,
      rejectSymlinks: true,
    );
    final archiveFiles = <String, Uint8List>{
      for (final entry in decodedEntries) entry.name: entry.bytes,
    };
    final manifestBytes = archiveFiles['manifest.json'];
    if (manifestBytes == null) {
      throw const FormatException('Media manifest is missing');
    }
    final manifest = jsonDecode(utf8.decode(manifestBytes))
        as Map<String, dynamic>;
    if (manifest['app'] != 'NativeTavern' || manifest['version'] != 1) {
      throw const FormatException('Unsupported media backup');
    }

    // Derive storage root replacements from the authenticated .ntb package.
    final replacements = _storageRootReplacements(
      backupPackage,
      documents,
      nativeData,
    );

    var restored = 0;
    var skipped = 0;
    var processed = 0;
    final restoredJsonFiles = <File>[];
    final files = manifest['files'];
    if (files is! List) throw const FormatException('Invalid media file list');
    if (files.length > _mediaZipLimits.maxEntries) {
      throw const FormatException('Media manifest exceeds maximum entry count');
    }
    onProgress?.call(0, files.length);
    for (final raw in files) {
      try {
        final item = Map<String, dynamic>.from(raw as Map);
        final archivePath = item['archivePath'] as String;
        final storageRoot = item['storageRoot'] as String;
        final relativePath = item['relativePath'] as String;
        if (!_isSafeRelativePath(relativePath) ||
            !archivePath.startsWith('files/$storageRoot/') ||
            !isAllowedMediaRestoreTarget(
              storageRoot: storageRoot,
              relativePath: relativePath,
            )) {
          throw const FormatException('Disallowed or unsafe media target path');
        }
        final root = switch (storageRoot) {
          'documents' => documents.path,
          'nativeData' => nativeData.path,
          _ => throw const FormatException('Unknown media storage root'),
        };
        final destinationPath = path.normalize(path.join(root, relativePath));
        if (!path.isWithin(path.normalize(root), destinationPath)) {
          throw const FormatException('Media path escapes its storage root');
        }
        final fileBytes = archiveFiles[archivePath];
        if (fileBytes == null) {
          throw const FormatException('Media file is missing');
        }
        if (item['size'] != fileBytes.length ||
            item['sha256'] != sha256.convert(fileBytes).toString()) {
          throw const FormatException('Media checksum mismatch');
        }
        final destination = File(destinationPath);
        final normalizedRelSlashes = relativePath.replaceAll('\\', '/');
        final isSpriteJson = storageRoot == 'nativeData' &&
            normalizedRelSlashes.startsWith('sprites/') &&
            path.extension(destination.path).toLowerCase() == '.json';
        if (isSpriteJson) {
          // Sanitize sprite pack JSON BEFORE writing to disk so arbitrary
          // paths or path traversal cannot enter sprite metadata (S4).
          final decodedText = utf8.decode(fileBytes);
          final rewrittenText = _replacePathsInString(decodedText, replacements);
          final sanitizedText = sanitizeSpritePackJson(
            rewrittenText,
            characterSpritesDir: destination.parent,
          );
          await destination.parent.create(recursive: true);
          await destination.writeAsString(sanitizedText, flush: true);
        } else {
          final isEncryptedImageTarget = ((storageRoot == 'documents' &&
                      normalizedRelSlashes.startsWith('chat_images/')) ||
                  (storageRoot == 'nativeData' &&
                      (normalizedRelSlashes.startsWith('avatars/') ||
                          normalizedRelSlashes.startsWith('backgrounds/') ||
                          normalizedRelSlashes.startsWith('sprites/') ||
                          normalizedRelSlashes.startsWith('moments/') ||
                          normalizedRelSlashes.startsWith('worlds/') ||
                          normalizedRelSlashes.startsWith('attachments/')))) &&
              VaultMediaCipher.isImageMediaPath(destination.path);
          if (isEncryptedImageTarget) {
            await VaultMediaCipher.instance.writeFile(destination, fileBytes);
          } else {
            await destination.parent.create(recursive: true);
            await destination.writeAsBytes(fileBytes, flush: true);
          }
          if (path.extension(destination.path).toLowerCase() == '.json') {
            restoredJsonFiles.add(destination);
          }
        }
        restored++;
      } catch (error) {
        skipped++;
        if (kDebugMode) {
          debugPrint('CloudBackupService: Skipped media entry: $error');
        }
      } finally {
        processed++;
        onProgress?.call(processed, files.length);
      }
    }

    for (final file in restoredJsonFiles) {
      try {
        final original = await file.readAsString();
        final rewritten = _replacePathsInString(original, replacements);
        if (rewritten != original) {
          await file.writeAsString(rewritten, flush: true);
        }
      } catch (_) {
        // Metadata repair is best effort; the image files are still restored.
      }
    }
    final rewrittenPackage = Map<String, dynamic>.from(
      _replacePaths(backupPackage, replacements) as Map,
    );
    return CloudMediaRestoreOutcome(
      backupPackage: rewrittenPackage,
      restoredFiles: restored,
      skippedFiles: skipped,
      warning:
          skipped == 0 ? null : '$skipped media files could not be restored.',
    );
  }

  Object? _replacePaths(Object? value, Map<String, String> replacements) {
    if (value is Map) {
      return {
        for (final entry in value.entries)
          entry.key.toString(): _replacePaths(entry.value, replacements),
      };
    }
    if (value is List) {
      return value.map((entry) => _replacePaths(entry, replacements)).toList();
    }
    if (value is String) return _replacePathsInString(value, replacements);
    return value;
  }

  String _replacePathsInString(String value, Map<String, String> replacements) {
    if (replacements.isEmpty) return value;
    final trimmed = value.trimLeft();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        final decoded = jsonDecode(value);
        return jsonEncode(_replacePaths(decoded, replacements));
      } catch (_) {
        // Fall through to plain string replacement for non-JSON text.
      }
    }
    var result = value;
    for (final entry in replacements.entries) {
      result = result.replaceAll(entry.key, entry.value);
    }
    return result;
  }

  bool _isSafeRelativePath(String value) {
    if (value.isEmpty || path.isAbsolute(value)) return false;
    final normalized = path.normalize(value);
    return normalized != '..' &&
        !normalized.startsWith('../') &&
        !path.split(normalized).contains('..');
  }

  /// Merge backup data with local data
  Future<MergeResult> mergeData({
    required Map<String, dynamic> backupData,
    required Map<String, dynamic> localData,
    required RestoreMode mode,
  }) async {
    final result = MergeResult();

    // Get the actual data from backup package
    final backupItems =
        backupData['data'] as Map<String, dynamic>? ?? backupData;

    // Merge each data type
    if (backupItems.containsKey('characters')) {
      final mergedChars = await _mergeCollection(
        backup: backupItems['characters'] as Map<String, dynamic>? ?? {},
        local: localData['characters'] as Map<String, dynamic>? ?? {},
        mode: mode,
        idKey: 'id',
        timestampKey: 'modifiedAt',
      );
      result.charactersAdded = mergedChars.added;
      result.charactersUpdated = mergedChars.updated;
      result.charactersSkipped = mergedChars.skipped;
    }

    if (backupItems.containsKey('chats')) {
      final mergedChats = await _mergeCollection(
        backup: backupItems['chats'] as Map<String, dynamic>? ?? {},
        local: localData['chats'] as Map<String, dynamic>? ?? {},
        mode: mode,
        idKey: 'id',
        timestampKey: 'updatedAt',
      );
      result.chatsAdded = mergedChats.added;
      result.chatsUpdated = mergedChats.updated;
      result.chatsSkipped = mergedChats.skipped;
    }

    if (backupItems.containsKey('messages')) {
      final mergedMsgs = await _mergeCollection(
        backup: backupItems['messages'] as Map<String, dynamic>? ?? {},
        local: localData['messages'] as Map<String, dynamic>? ?? {},
        mode: mode,
        idKey: 'id',
        timestampKey: 'timestamp',
      );
      result.messagesAdded = mergedMsgs.added;
      result.messagesUpdated = mergedMsgs.updated;
      result.messagesSkipped = mergedMsgs.skipped;
    }

    if (backupItems.containsKey('worldInfo')) {
      final mergedWi = await _mergeCollection(
        backup: backupItems['worldInfo'] as Map<String, dynamic>? ?? {},
        local: localData['worldInfo'] as Map<String, dynamic>? ?? {},
        mode: mode,
        idKey: 'id',
        timestampKey: 'modifiedAt',
      );
      result.worldInfoAdded = mergedWi.added;
      result.worldInfoUpdated = mergedWi.updated;
      result.worldInfoSkipped = mergedWi.skipped;
    }

    return result;
  }

  /// Merge a collection of items
  Future<_MergeCollectionResult> _mergeCollection({
    required Map<String, dynamic> backup,
    required Map<String, dynamic> local,
    required RestoreMode mode,
    required String idKey,
    required String timestampKey,
  }) async {
    int added = 0;
    int updated = 0;
    int skipped = 0;

    final result = Map<String, dynamic>.from(local);

    for (final entry in backup.entries) {
      final backupItem = entry.value as Map<String, dynamic>;
      final id = backupItem[idKey] as String?;

      if (id == null) {
        skipped++;
        continue;
      }

      final localItem = local[id] as Map<String, dynamic>?;

      switch (mode) {
        case RestoreMode.replace:
          result[id] = backupItem;
          if (localItem == null) {
            added++;
          } else {
            updated++;
          }
          break;

        case RestoreMode.merge:
          if (localItem == null) {
            result[id] = backupItem;
            added++;
          } else {
            // Compare timestamps, newer wins
            final backupTime = _parseDateTime(backupItem[timestampKey]);
            final localTime = _parseDateTime(localItem[timestampKey]);

            if (backupTime != null &&
                localTime != null &&
                backupTime.isAfter(localTime)) {
              result[id] = backupItem;
              updated++;
            } else {
              skipped++;
            }
          }
          break;

        case RestoreMode.addNewOnly:
          if (localItem == null) {
            result[id] = backupItem;
            added++;
          } else {
            skipped++;
          }
          break;
      }
    }

    return _MergeCollectionResult(
      data: result,
      added: added,
      updated: updated,
      skipped: skipped,
    );
  }

  DateTime? _parseDateTime(dynamic value) {
    if (value == null) return null;
    if (value is DateTime) return value;
    if (value is String) return DateTime.tryParse(value);
    if (value is int) return DateTime.fromMillisecondsSinceEpoch(value);
    return null;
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

/// Result of a merge operation
class MergeResult {
  int charactersAdded = 0;
  int charactersUpdated = 0;
  int charactersSkipped = 0;

  int chatsAdded = 0;
  int chatsUpdated = 0;
  int chatsSkipped = 0;

  int messagesAdded = 0;
  int messagesUpdated = 0;
  int messagesSkipped = 0;

  int worldInfoAdded = 0;
  int worldInfoUpdated = 0;
  int worldInfoSkipped = 0;

  int get totalAdded =>
      charactersAdded + chatsAdded + messagesAdded + worldInfoAdded;
  int get totalUpdated =>
      charactersUpdated + chatsUpdated + messagesUpdated + worldInfoUpdated;
  int get totalSkipped =>
      charactersSkipped + chatsSkipped + messagesSkipped + worldInfoSkipped;

  @override
  String toString() {
    return 'MergeResult(added: $totalAdded, updated: $totalUpdated, skipped: $totalSkipped)';
  }
}

class _MergeCollectionResult {
  final Map<String, dynamic> data;
  final int added;
  final int updated;
  final int skipped;

  _MergeCollectionResult({
    required this.data,
    required this.added,
    required this.updated,
    required this.skipped,
  });
}

class _CloudMediaSource {
  final File file;
  final String storageRoot;
  final String relativePath;
  final String archivePath;
  final CloudMediaCategory category;

  const _CloudMediaSource({
    required this.file,
    required this.storageRoot,
    required this.relativePath,
    required this.archivePath,
    required this.category,
  });
}
