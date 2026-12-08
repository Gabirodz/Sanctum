import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:file_picker/file_picker.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'dart:convert';
import 'package:native_tavern/domain/services/cloud_backup_service.dart';
import 'package:native_tavern/domain/services/database_backup_service.dart';
import 'package:native_tavern/domain/services/google_drive_service.dart';

/// Provider for cloud backup service
final cloudBackupServiceProvider = Provider<CloudBackupService>((ref) {
  return CloudBackupService.instance;
});

/// Provider for Google Drive service
final googleDriveServiceProvider = Provider<GoogleDriveService>((ref) {
  return GoogleDriveService.instance;
});

/// Provider for checking iCloud availability
final iCloudAvailableProvider = FutureProvider<bool>((ref) async {
  final service = ref.watch(cloudBackupServiceProvider);
  return service.isICloudAvailable();
});

/// Provider for checking if user is signed into Google Drive
final googleDriveSignedInProvider = StateProvider<bool>((ref) {
  return GoogleDriveService.instance.isSignedIn;
});

/// Provider for Google Drive user info
final googleDriveUserProvider = Provider<Map<String, String?>>((ref) {
  final service = GoogleDriveService.instance;
  return {
    'email': service.currentUserEmail,
    'displayName': service.currentUserDisplayName,
    'photoUrl': service.currentUserPhotoUrl,
  };
});

/// Provider for iCloud backups list
final iCloudBackupsProvider =
    FutureProvider<List<CloudBackupInfo>>((ref) async {
  final service = ref.watch(cloudBackupServiceProvider);
  return service.listICloudBackups();
});

/// Provider for Google Drive backups list
final googleDriveBackupsProvider =
    FutureProvider<List<GoogleDriveBackupInfo>>((ref) async {
  final isSignedIn = ref.watch(googleDriveSignedInProvider);
  if (!isSignedIn) return [];

  final service = ref.watch(googleDriveServiceProvider);
  return service.listBackups();
});

/// Cloud backup settings
class CloudBackupSettings {
  final bool iCloudEnabled;
  final bool googleDriveEnabled;
  final bool autoSyncEnabled;
  final DateTime? lastICloudSync;
  final DateTime? lastGoogleDriveSync;
  final RestoreMode defaultRestoreMode;
  final bool includeCharacterImages;
  final bool includeWorldInfoImages;
  final bool includeConversationImages;
  final bool includeBackgrounds;
  final bool includeLive2D;

  const CloudBackupSettings({
    this.iCloudEnabled = false,
    this.googleDriveEnabled = false,
    this.autoSyncEnabled = false,
    this.lastICloudSync,
    this.lastGoogleDriveSync,
    this.defaultRestoreMode = RestoreMode.merge,
    this.includeCharacterImages = false,
    this.includeWorldInfoImages = false,
    this.includeConversationImages = false,
    this.includeBackgrounds = false,
    this.includeLive2D = false,
  });

  CloudBackupOptions get backupOptions => CloudBackupOptions(
        mediaCategories: {
          if (includeCharacterImages) CloudMediaCategory.characterImages,
          if (includeWorldInfoImages) CloudMediaCategory.worldInfoImages,
          if (includeConversationImages) CloudMediaCategory.conversationImages,
          if (includeBackgrounds) CloudMediaCategory.backgrounds,
          if (includeLive2D) CloudMediaCategory.live2d,
        },
      );

  CloudBackupSettings copyWith({
    bool? iCloudEnabled,
    bool? googleDriveEnabled,
    bool? autoSyncEnabled,
    DateTime? lastICloudSync,
    DateTime? lastGoogleDriveSync,
    RestoreMode? defaultRestoreMode,
    bool? includeCharacterImages,
    bool? includeWorldInfoImages,
    bool? includeConversationImages,
    bool? includeBackgrounds,
    bool? includeLive2D,
  }) {
    return CloudBackupSettings(
      iCloudEnabled: iCloudEnabled ?? this.iCloudEnabled,
      googleDriveEnabled: googleDriveEnabled ?? this.googleDriveEnabled,
      autoSyncEnabled: autoSyncEnabled ?? this.autoSyncEnabled,
      lastICloudSync: lastICloudSync ?? this.lastICloudSync,
      lastGoogleDriveSync: lastGoogleDriveSync ?? this.lastGoogleDriveSync,
      defaultRestoreMode: defaultRestoreMode ?? this.defaultRestoreMode,
      includeCharacterImages:
          includeCharacterImages ?? this.includeCharacterImages,
      includeWorldInfoImages:
          includeWorldInfoImages ?? this.includeWorldInfoImages,
      includeConversationImages:
          includeConversationImages ?? this.includeConversationImages,
      includeBackgrounds: includeBackgrounds ?? this.includeBackgrounds,
      includeLive2D: includeLive2D ?? this.includeLive2D,
    );
  }

  Map<String, dynamic> toJson() => {
        'iCloudEnabled': iCloudEnabled,
        'googleDriveEnabled': googleDriveEnabled,
        'autoSyncEnabled': autoSyncEnabled,
        'lastICloudSync': lastICloudSync?.toIso8601String(),
        'lastGoogleDriveSync': lastGoogleDriveSync?.toIso8601String(),
        'defaultRestoreMode': defaultRestoreMode.name,
        'includeCharacterImages': includeCharacterImages,
        'includeWorldInfoImages': includeWorldInfoImages,
        'includeConversationImages': includeConversationImages,
        'includeBackgrounds': includeBackgrounds,
        'includeLive2D': includeLive2D,
      };

  factory CloudBackupSettings.fromJson(Map<String, dynamic> json) {
    return CloudBackupSettings(
      iCloudEnabled: json['iCloudEnabled'] as bool? ?? false,
      googleDriveEnabled: json['googleDriveEnabled'] as bool? ?? false,
      autoSyncEnabled: json['autoSyncEnabled'] as bool? ?? false,
      lastICloudSync: json['lastICloudSync'] != null
          ? DateTime.tryParse(json['lastICloudSync'] as String)
          : null,
      lastGoogleDriveSync: json['lastGoogleDriveSync'] != null
          ? DateTime.tryParse(json['lastGoogleDriveSync'] as String)
          : null,
      defaultRestoreMode: RestoreMode.values.firstWhere(
        (m) => m.name == json['defaultRestoreMode'],
        orElse: () => RestoreMode.merge,
      ),
      includeCharacterImages: json['includeCharacterImages'] as bool? ?? false,
      includeWorldInfoImages: json['includeWorldInfoImages'] as bool? ?? false,
      includeConversationImages:
          json['includeConversationImages'] as bool? ?? false,
      includeBackgrounds: json['includeBackgrounds'] as bool? ?? false,
      includeLive2D: json['includeLive2D'] as bool? ?? false,
    );
  }
}

/// Provider for cloud backup settings
final cloudBackupSettingsProvider =
    StateNotifierProvider<CloudBackupSettingsNotifier, CloudBackupSettings>(
        (ref) {
  return CloudBackupSettingsNotifier();
});

/// Notifier for cloud backup settings
class CloudBackupSettingsNotifier extends StateNotifier<CloudBackupSettings> {
  static const _storageKey = 'cloud_backup_settings';

  CloudBackupSettingsNotifier() : super(const CloudBackupSettings()) {
    _loadSettings();
  }

  Future<void> _loadSettings() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      final jsonStr = prefs.getString(_storageKey);
      if (jsonStr != null) {
        final decoded = jsonDecode(jsonStr);
        if (decoded is Map<String, dynamic>) {
          state = CloudBackupSettings.fromJson(decoded);
        }
      }
    } catch (e) {
      if (kDebugMode) {
        debugPrint('Error loading cloud backup settings: $e');
      }
    }
  }

  Future<void> _saveSettings() async {
    try {
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString(_storageKey, jsonEncode(state.toJson()));
    } catch (e) {
      if (kDebugMode) {
        debugPrint('Error saving cloud backup settings: $e');
      }
    }
  }

  void setICloudEnabled(bool value) {
    state = state.copyWith(iCloudEnabled: value);
    _saveSettings();
  }

  void setGoogleDriveEnabled(bool value) {
    state = state.copyWith(googleDriveEnabled: value);
    _saveSettings();
  }

  void setAutoSyncEnabled(bool value) {
    state = state.copyWith(autoSyncEnabled: value);
    _saveSettings();
  }

  void setDefaultRestoreMode(RestoreMode mode) {
    state = state.copyWith(defaultRestoreMode: mode);
    _saveSettings();
  }

  void setIncludeCharacterImages(bool value) {
    state = state.copyWith(includeCharacterImages: value);
    _saveSettings();
  }

  void setIncludeWorldInfoImages(bool value) {
    state = state.copyWith(includeWorldInfoImages: value);
    _saveSettings();
  }

  void setIncludeConversationImages(bool value) {
    state = state.copyWith(includeConversationImages: value);
    _saveSettings();
  }

  void setIncludeBackgrounds(bool value) {
    state = state.copyWith(includeBackgrounds: value);
    _saveSettings();
  }

  void setIncludeLive2D(bool value) {
    state = state.copyWith(includeLive2D: value);
    _saveSettings();
  }

  void updateLastICloudSync() {
    state = state.copyWith(lastICloudSync: DateTime.now());
    _saveSettings();
  }

  void updateLastGoogleDriveSync() {
    state = state.copyWith(lastGoogleDriveSync: DateTime.now());
    _saveSettings();
  }
}

/// Cloud backup operation state
enum CloudBackupOperationStage {
  preparingData,
  scanningMedia,
  compressingMedia,
  uploadingData,
  uploadingMedia,
  downloadingData,
  downloadingMedia,
  verifyingMedia,
  restoringMedia,
  restoringData,
}

const _notProvided = Object();

class CloudBackupOperationState {
  final bool isLoading;
  final String? currentOperation;
  final double? progress;
  final String? error;
  final String? warning;
  final bool? mediaIncluded;
  final int? mediaRestoredFiles;
  final Set<CloudMediaCategory>? mediaCategories;
  final CloudBackupOperationStage? stage;
  final int? processedItems;
  final int? totalItems;
  final CloudBackupStatus status;

  const CloudBackupOperationState({
    this.isLoading = false,
    this.currentOperation,
    this.progress,
    this.error,
    this.warning,
    this.mediaIncluded,
    this.mediaRestoredFiles,
    this.mediaCategories,
    this.stage,
    this.processedItems,
    this.totalItems,
    this.status = CloudBackupStatus.idle,
  });

  CloudBackupOperationState copyWith({
    bool? isLoading,
    Object? currentOperation = _notProvided,
    Object? progress = _notProvided,
    Object? error = _notProvided,
    Object? warning = _notProvided,
    Object? mediaIncluded = _notProvided,
    Object? mediaRestoredFiles = _notProvided,
    Object? mediaCategories = _notProvided,
    Object? stage = _notProvided,
    Object? processedItems = _notProvided,
    Object? totalItems = _notProvided,
    CloudBackupStatus? status,
  }) {
    return CloudBackupOperationState(
      isLoading: isLoading ?? this.isLoading,
      currentOperation: identical(currentOperation, _notProvided)
          ? this.currentOperation
          : currentOperation as String?,
      progress: identical(progress, _notProvided)
          ? this.progress
          : progress as double?,
      error: identical(error, _notProvided) ? this.error : error as String?,
      warning:
          identical(warning, _notProvided) ? this.warning : warning as String?,
      mediaIncluded: identical(mediaIncluded, _notProvided)
          ? this.mediaIncluded
          : mediaIncluded as bool?,
      mediaRestoredFiles: identical(mediaRestoredFiles, _notProvided)
          ? this.mediaRestoredFiles
          : mediaRestoredFiles as int?,
      mediaCategories: identical(mediaCategories, _notProvided)
          ? this.mediaCategories
          : mediaCategories as Set<CloudMediaCategory>?,
      stage: identical(stage, _notProvided)
          ? this.stage
          : stage as CloudBackupOperationStage?,
      processedItems: identical(processedItems, _notProvided)
          ? this.processedItems
          : processedItems as int?,
      totalItems: identical(totalItems, _notProvided)
          ? this.totalItems
          : totalItems as int?,
      status: status ?? this.status,
    );
  }
}

/// Provider for cloud backup operations
final cloudBackupOperationProvider = StateNotifierProvider<
    CloudBackupOperationNotifier, CloudBackupOperationState>((ref) {
  return CloudBackupOperationNotifier(ref);
});

/// Notifier for cloud backup operations
class CloudBackupOperationNotifier
    extends StateNotifier<CloudBackupOperationState> {
  final Ref _ref;

  CloudBackupOperationNotifier(this._ref)
      : super(const CloudBackupOperationState());

  CloudBackupService get _service => _ref.read(cloudBackupServiceProvider);

  /// Upload backup to iCloud
  Future<CloudBackupInfo?> uploadToICloud(
    Future<Map<String, dynamic>> Function() loadData, {
    required String encryptionPassphrase,
  }) async {
    state = const CloudBackupOperationState(
      isLoading: true,
      stage: CloudBackupOperationStage.preparingData,
      progress: 0,
      status: CloudBackupStatus.uploading,
    );

    CloudBackupArtifacts? artifacts;
    try {
      final data = await loadData();
      // Create encrypted backup files (.ntb + optional encrypted .ntm sidecar)
      final settings = _ref.read(cloudBackupSettingsProvider);
      artifacts = await _service.createCloudBackupArtifacts(
        data: data,
        provider: CloudProvider.iCloud,
        options: settings.backupOptions,
        encryptionPassphrase: encryptionPassphrase,
        requireEncryption: true,
        onProgress: _handleArtifactProgress,
      );

      state = state.copyWith(
        stage: CloudBackupOperationStage.uploadingData,
        processedItems: null,
        totalItems: null,
        progress: 0.55,
      );

      // Upload to iCloud
      final backup = await _service.uploadToICloud(
        backupFile: artifacts.dataFile,
        mediaFile: artifacts.mediaFile,
        onPartChanged: (part) {
          state = state.copyWith(
            stage: part == CloudBackupTransferPart.data
                ? CloudBackupOperationStage.uploadingData
                : CloudBackupOperationStage.uploadingMedia,
          );
        },
        onProgress: (progress) {
          state = state.copyWith(progress: 0.55 + progress * 0.45);
        },
      );

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        stage: null,
        processedItems: null,
        totalItems: null,
        status: CloudBackupStatus.success,
        warning: _service.lastMediaWarning,
      );

      // Update settings
      _ref.read(cloudBackupSettingsProvider.notifier).updateLastICloudSync();

      // Refresh backups list
      _ref.invalidate(iCloudBackupsProvider);

      return backup;
    } catch (e, stackTrace) {
      if (kDebugMode) {
        debugPrint('[CloudBackup] uploadToICloud error: $e');
        debugPrint('[CloudBackup] Stack trace: $stackTrace');
      }
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        stage: null,
        processedItems: null,
        totalItems: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return null;
    } finally {
      if (artifacts != null) {
        await _service.cleanupArtifacts(artifacts);
      }
    }
  }

  /// Download and restore from iCloud.
  ///
  /// When [confirmBeforeRestore] is provided, it runs after decryption and
  /// before any local preferences, text files, media files, or database rows
  /// are modified (S2).
  Future<MergeResult?> downloadFromICloud({
    required CloudBackupInfo backup,
    required RestoreMode mode,
    required Map<String, dynamic> localData,
    required String decryptionPassphrase,
    required Future<void> Function(Map<String, dynamic> data, RestoreMode mode)
        restoreCallback,
    Future<bool> Function(Map<String, dynamic> backupData)?
        confirmBeforeRestore,
  }) async {
    state = const CloudBackupOperationState(
      isLoading: true,
      stage: CloudBackupOperationStage.downloadingData,
      progress: 0,
      status: CloudBackupStatus.downloading,
    );

    try {
      // Download and decrypt backup without mutating local state yet (S2).
      var backupData = await _service.downloadFromICloud(
        backup: backup,
        decryptionPassphrase: decryptionPassphrase,
        restoreMedia: false,
        onPartChanged: (part) {
          state = state.copyWith(
            stage: part == CloudBackupTransferPart.data
                ? CloudBackupOperationStage.downloadingData
                : CloudBackupOperationStage.downloadingMedia,
          );
        },
        onProgress: (progress) {
          state = state.copyWith(progress: progress * 0.5);
        },
      );

      if (confirmBeforeRestore != null) {
        final approved = await confirmBeforeRestore(backupData);
        if (!approved) {
          state = const CloudBackupOperationState(
            isLoading: false,
            status: CloudBackupStatus.idle,
          );
          return null;
        }
      }

      backupData = await _service.restoreTextStateSafely(
        backupData,
        mode: _toImportMode(mode),
      );
      backupData = await _service.restoreICloudMediaIfPresent(
        backup: backup,
        backupPackage: backupData,
        decryptionPassphrase: decryptionPassphrase,
        onPartChanged: (part) {
          state = state.copyWith(
            stage: part == CloudBackupTransferPart.data
                ? CloudBackupOperationStage.downloadingData
                : CloudBackupOperationStage.downloadingMedia,
          );
        },
        onMediaProgress: (processed, total) {
          final fraction = total == 0 ? 1.0 : processed / total;
          state = state.copyWith(
            stage: CloudBackupOperationStage.restoringMedia,
            processedItems: processed,
            totalItems: total,
            progress: 0.6 + fraction * 0.2,
          );
        },
      );

      state = state.copyWith(
        stage: CloudBackupOperationStage.restoringData,
        processedItems: null,
        totalItems: null,
        progress: 0.8,
      );

      // Merge/restore data
      final mergeResult = await _service.mergeData(
        backupData: backupData,
        localData: localData,
        mode: mode,
      );

      // Apply restored data
      await restoreCallback(backupData, mode);

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        stage: null,
        processedItems: null,
        totalItems: null,
        status: CloudBackupStatus.success,
        warning: (backupData['_mediaRestoreWarning'] ??
            backupData['_textRestoreWarning']) as String?,
        mediaIncluded: backupData['media'] is Map,
        mediaRestoredFiles: backupData['_mediaRestoredFiles'] as int?,
        mediaCategories: _mediaCategoriesFromBackup(backupData),
      );

      return mergeResult;
    } catch (e, stackTrace) {
      if (kDebugMode) {
        debugPrint('[CloudBackup] downloadFromICloud error: $e');
        debugPrint('[CloudBackup] Stack trace: $stackTrace');
      }
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        stage: null,
        processedItems: null,
        totalItems: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return null;
    }
  }

  /// Delete backup from iCloud
  Future<bool> deleteICloudBackup(CloudBackupInfo backup) async {
    state = state.copyWith(
      isLoading: true,
      currentOperation: 'Deleting backup...',
      error: null,
    );

    try {
      await _service.deleteICloudBackup(backup);

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        status: CloudBackupStatus.success,
      );

      // Refresh backups list
      _ref.invalidate(iCloudBackupsProvider);

      return true;
    } catch (e, stackTrace) {
      debugPrint('[CloudBackup] deleteICloudBackup error: $e');
      debugPrint('[CloudBackup] Stack trace: $stackTrace');
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return false;
    }
  }

  /// Export encrypted backup to file
  Future<File?> exportToFile(
    Map<String, dynamic> data, {
    required String encryptionPassphrase,
  }) async {
    state = state.copyWith(
      isLoading: true,
      currentOperation: 'Creating encrypted backup file...',
      status: CloudBackupStatus.uploading,
      error: null,
    );

    File? tempFile;
    try {
      tempFile = await _service.exportForGoogleDrive(
        data: data,
        encryptionPassphrase: encryptionPassphrase,
        requireEncryption: true,
      );

      // Let user pick destination (file_picker 10.x requires `bytes:` on Android/iOS, BUG-5)
      final isMobile = Platform.isAndroid || Platform.isIOS;
      final bytes = isMobile ? await tempFile.readAsBytes() : null;
      final result = await FilePicker.platform.saveFile(
        dialogTitle: 'Save encrypted backup to Google Drive or other location',
        fileName: tempFile.uri.pathSegments.last,
        type: FileType.any,
        bytes: bytes,
      );

      if (result != null) {
        final destFile = isMobile ? File(result) : await tempFile.copy(result);

        state = state.copyWith(
          isLoading: false,
          currentOperation: null,
          status: CloudBackupStatus.success,
        );

        _ref
            .read(cloudBackupSettingsProvider.notifier)
            .updateLastGoogleDriveSync();

        return destFile;
      }

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        status: CloudBackupStatus.idle,
      );

      return null;
    } catch (e, stackTrace) {
      if (kDebugMode) {
        debugPrint('[CloudBackup] exportToFile error: $e');
        debugPrint('[CloudBackup] Stack trace: $stackTrace');
      }
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return null;
    } finally {
      if (tempFile != null && await tempFile.exists()) {
        try {
          await tempFile.delete();
        } catch (_) {}
      }
    }
  }

  /// Import encrypted backup from file.
  ///
  /// When [confirmBeforeRestore] is provided, it runs after decryption and
  /// before any local preferences, text files, media files, or database rows
  /// are modified (S2).
  Future<MergeResult?> importFromFile({
    required RestoreMode mode,
    required Map<String, dynamic> localData,
    required String decryptionPassphrase,
    required Future<void> Function(Map<String, dynamic> data, RestoreMode mode)
        restoreCallback,
    Future<bool> Function(Map<String, dynamic> backupData)?
        confirmBeforeRestore,
  }) async {
    state = state.copyWith(
      isLoading: true,
      currentOperation: 'Selecting file...',
      status: CloudBackupStatus.downloading,
      error: null,
    );

    try {
      final result = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: const ['ntb', 'ntm'],
        allowMultiple: true,
        dialogTitle: 'Select the .ntb backup and its matching .ntm media file',
      );

      if (result == null || result.files.isEmpty) {
        state = state.copyWith(
          isLoading: false,
          currentOperation: null,
          status: CloudBackupStatus.idle,
        );
        return null;
      }

      final dataFiles = result.files
          .where((selected) => selected.name.toLowerCase().endsWith('.ntb'))
          .toList();
      if (dataFiles.length != 1) {
        throw Exception('Select exactly one Sanctum .ntb backup file');
      }
      final dataSelection = dataFiles.single;
      final filePath = dataSelection.path;
      if (filePath == null) {
        throw Exception('The selected backup file is not locally accessible');
      }
      final file = File(filePath);
      final expectedMediaName =
          '${dataSelection.name.substring(0, dataSelection.name.length - 4)}.ntm';
      final mediaSelection = result.files.cast<PlatformFile?>().firstWhere(
            (candidate) => candidate?.name == expectedMediaName,
            orElse: () => null,
          );
      final selectedMediaFile =
          mediaSelection?.path == null ? null : File(mediaSelection!.path!);

      state = state.copyWith(
        currentOperation: 'Decrypting data backup...',
        progress: 0.3,
      );

      var backupData = await _service.importFromFile(
        file,
        mediaFile: selectedMediaFile,
        decryptionPassphrase: decryptionPassphrase,
        restoreMedia: false,
      );

      if (confirmBeforeRestore != null) {
        final approved = await confirmBeforeRestore(backupData);
        if (!approved) {
          state = const CloudBackupOperationState(
            isLoading: false,
            status: CloudBackupStatus.idle,
          );
          return null;
        }
      }

      backupData = await _service.restoreTextStateSafely(
        backupData,
        mode: _toImportMode(mode),
      );

      final mediaMeta = backupData['media'];
      final mediaName =
          mediaMeta is Map ? mediaMeta['fileName'] as String? : null;
      final isSafeCompanionName = mediaName != null &&
          mediaName.endsWith('.ntm') &&
          !mediaName.contains('/') &&
          !mediaName.contains('\\') &&
          !mediaName.contains('..') &&
          mediaName.trim() == mediaName;
      if (isSafeCompanionName) {
        final resolvedMediaFile = selectedMediaFile ??
            File('${file.parent.path}${Platform.pathSeparator}$mediaName');
        if (await resolvedMediaFile.exists()) {
          state = state.copyWith(
            currentOperation: 'Restoring media...',
            progress: 0.5,
          );
          final outcome = await _service.restoreMediaFile(
            backupPackage: backupData,
            mediaFile: resolvedMediaFile,
            decryptionPassphrase: decryptionPassphrase,
          );
          backupData = outcome.backupPackage;
          backupData['_mediaRestoredFiles'] = outcome.restoredFiles;
          backupData['_mediaSkippedFiles'] = outcome.skippedFiles;
          if (outcome.warning != null) {
            backupData['_mediaRestoreWarning'] = outcome.warning;
          }
        } else {
          backupData['_mediaRestoreWarning'] =
              'Optional media backup was not found.';
        }
      }

      state = state.copyWith(
        currentOperation: 'Restoring data...',
        progress: 0.6,
      );

      // Merge/restore data
      final mergeResult = await _service.mergeData(
        backupData: backupData,
        localData: localData,
        mode: mode,
      );

      // Apply restored data
      await restoreCallback(backupData, mode);

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        status: CloudBackupStatus.success,
        warning: (backupData['_mediaRestoreWarning'] ??
            backupData['_textRestoreWarning']) as String?,
        mediaIncluded: backupData['media'] is Map,
        mediaRestoredFiles: backupData['_mediaRestoredFiles'] as int?,
        mediaCategories: _mediaCategoriesFromBackup(backupData),
      );

      return mergeResult;
    } catch (e, stackTrace) {
      if (kDebugMode) {
        debugPrint('[CloudBackup] importFromFile error: $e');
        debugPrint('[CloudBackup] Stack trace: $stackTrace');
      }
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return null;
    }
  }

  void clearError() {
    state = state.copyWith(error: null, status: CloudBackupStatus.idle);
  }

  // ============ Google Drive Methods ============

  GoogleDriveService get _googleDriveService =>
      _ref.read(googleDriveServiceProvider);

  /// Sign in to Google Drive
  Future<bool> signInToGoogleDrive() async {
    state = state.copyWith(
      isLoading: true,
      currentOperation: 'Signing in to Google...',
      error: null,
    );

    try {
      final success = await _googleDriveService.signIn();

      if (success) {
        _ref.read(googleDriveSignedInProvider.notifier).state = true;
        _ref.invalidate(googleDriveUserProvider);
        _ref.invalidate(googleDriveBackupsProvider);
      }

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        status: success ? CloudBackupStatus.success : CloudBackupStatus.idle,
      );

      return success;
    } catch (e, stackTrace) {
      debugPrint('[CloudBackup] signInToGoogleDrive error: $e');
      debugPrint('[CloudBackup] Stack trace: $stackTrace');
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return false;
    }
  }

  /// Sign out from Google Drive
  Future<void> signOutFromGoogleDrive() async {
    await _googleDriveService.signOut();
    _ref.read(googleDriveSignedInProvider.notifier).state = false;
    _ref.invalidate(googleDriveUserProvider);
    _ref.invalidate(googleDriveBackupsProvider);
  }

  /// Upload encrypted backup to Google Drive
  Future<GoogleDriveBackupInfo?> uploadToGoogleDrive(
    Future<Map<String, dynamic>> Function() loadData, {
    required String encryptionPassphrase,
  }) async {
    state = const CloudBackupOperationState(
      isLoading: true,
      stage: CloudBackupOperationStage.preparingData,
      progress: 0,
      status: CloudBackupStatus.uploading,
    );

    CloudBackupArtifacts? artifacts;
    try {
      final data = await loadData();
      final settings = _ref.read(cloudBackupSettingsProvider);
      artifacts = await _service.createCloudBackupArtifacts(
        data: data,
        provider: CloudProvider.googleDrive,
        options: settings.backupOptions,
        encryptionPassphrase: encryptionPassphrase,
        requireEncryption: true,
        onProgress: _handleArtifactProgress,
      );
      state = state.copyWith(
        stage: CloudBackupOperationStage.uploadingData,
        processedItems: null,
        totalItems: null,
        progress: 0.55,
      );
      final backup = await _googleDriveService.uploadBackupFiles(
        dataFile: artifacts.dataFile,
        mediaFile: artifacts.mediaFile,
        onPartChanged: (part) {
          state = state.copyWith(
            stage: part == GoogleDriveBackupUploadPart.data
                ? CloudBackupOperationStage.uploadingData
                : CloudBackupOperationStage.uploadingMedia,
          );
        },
        onProgress: (progress) {
          state = state.copyWith(progress: 0.55 + progress * 0.45);
        },
      );

      if (backup != null) {
        _ref
            .read(cloudBackupSettingsProvider.notifier)
            .updateLastGoogleDriveSync();
        _ref.invalidate(googleDriveBackupsProvider);
      }

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        stage: null,
        processedItems: null,
        totalItems: null,
        status: backup != null
            ? CloudBackupStatus.success
            : CloudBackupStatus.error,
        error: backup == null ? 'Failed to upload backup' : null,
        warning:
            _service.lastMediaWarning ?? _googleDriveService.lastMediaWarning,
      );

      return backup;
    } catch (e, stackTrace) {
      if (kDebugMode) {
        debugPrint('[CloudBackup] uploadToGoogleDrive error: $e');
        debugPrint('[CloudBackup] Stack trace: $stackTrace');
      }
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        stage: null,
        processedItems: null,
        totalItems: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return null;
    } finally {
      if (artifacts != null) {
        await _service.cleanupArtifacts(artifacts);
      }
    }
  }

  void _handleArtifactProgress(CloudBackupArtifactProgress update) {
    switch (update.stage) {
      case CloudBackupArtifactStage.scanningMedia:
        state = state.copyWith(
          stage: CloudBackupOperationStage.scanningMedia,
          processedItems: null,
          totalItems: null,
          progress: 0.1,
        );
        break;
      case CloudBackupArtifactStage.compressingMedia:
        final total = update.totalFiles ?? 0;
        final fraction = total == 0 ? 0.0 : update.processedFiles / total;
        state = state.copyWith(
          stage: CloudBackupOperationStage.compressingMedia,
          processedItems: update.processedFiles,
          totalItems: update.totalFiles,
          progress: 0.1 + fraction * 0.4,
        );
        break;
      case CloudBackupArtifactStage.writingData:
        state = state.copyWith(
          stage: CloudBackupOperationStage.preparingData,
          processedItems: null,
          totalItems: null,
          progress: 0.5,
        );
        break;
    }
  }

  /// Download and restore encrypted backup from Google Drive.
  ///
  /// When [confirmBeforeRestore] is provided, it runs after decryption and
  /// before any local preferences, text files, media files, or database rows
  /// are modified (S2).
  Future<MergeResult?> downloadFromGoogleDrive({
    required String fileId,
    required RestoreMode mode,
    required Map<String, dynamic> localData,
    required String decryptionPassphrase,
    required Future<void> Function(Map<String, dynamic> data, RestoreMode mode)
        restoreCallback,
    Future<bool> Function(Map<String, dynamic> backupData)?
        confirmBeforeRestore,
  }) async {
    state = const CloudBackupOperationState(
      isLoading: true,
      stage: CloudBackupOperationStage.downloadingData,
      progress: 0,
      status: CloudBackupStatus.downloading,
    );

    try {
      // Download and decrypt backup without mutating local state yet (S2).
      final rawPackage = await _googleDriveService.downloadBackup(
        fileId: fileId,
        onProgress: (progress) {
          state = state.copyWith(progress: progress * 0.5);
        },
      );

      if (rawPackage == null) {
        throw Exception('Failed to download backup');
      }
      var backupData = await _service.decryptBackupPackageIfNeeded(
        rawPackage,
        passphrase: decryptionPassphrase,
      );

      if (confirmBeforeRestore != null) {
        final approved = await confirmBeforeRestore(backupData);
        if (!approved) {
          state = const CloudBackupOperationState(
            isLoading: false,
            status: CloudBackupStatus.idle,
          );
          return null;
        }
      }

      backupData = await _service.restoreTextStateSafely(
        backupData,
        mode: _toImportMode(mode),
      );

      final media = backupData['media'];
      if (media is Map && media['fileName'] is String) {
        state = state.copyWith(
          stage: CloudBackupOperationStage.downloadingMedia,
          progress: 0.5,
        );
        final mediaBytes = await _googleDriveService.downloadCompanionMedia(
          backupFileId: fileId,
          fileName: media['fileName'] as String,
        );
        if (mediaBytes == null) {
          backupData['_mediaRestoreWarning'] =
              'Optional media backup was not found.';
        } else {
          state = state.copyWith(
            stage: CloudBackupOperationStage.verifyingMedia,
            processedItems: 0,
            totalItems: media['fileCount'] as int?,
            progress: 0.6,
          );
          final outcome = await _service.restoreMediaBytesSafely(
            backupPackage: backupData,
            bytes: mediaBytes,
            decryptionPassphrase: decryptionPassphrase,
            onProgress: (processed, total) {
              final fraction = total == 0 ? 1.0 : processed / total;
              state = state.copyWith(
                stage: CloudBackupOperationStage.restoringMedia,
                processedItems: processed,
                totalItems: total,
                progress: 0.65 + fraction * 0.15,
              );
            },
          );
          backupData = outcome.backupPackage;
          backupData['_mediaRestoredFiles'] = outcome.restoredFiles;
          backupData['_mediaSkippedFiles'] = outcome.skippedFiles;
          if (outcome.warning != null) {
            backupData['_mediaRestoreWarning'] = outcome.warning;
          }
        }
      }

      state = state.copyWith(
        stage: CloudBackupOperationStage.restoringData,
        processedItems: null,
        totalItems: null,
        progress: 0.8,
      );

      // Merge/restore data
      final mergeResult = await _service.mergeData(
        backupData: backupData,
        localData: localData,
        mode: mode,
      );

      // Apply restored data
      await restoreCallback(backupData, mode);

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        stage: null,
        processedItems: null,
        totalItems: null,
        status: CloudBackupStatus.success,
        warning: (backupData['_mediaRestoreWarning'] ??
            backupData['_textRestoreWarning']) as String?,
        mediaIncluded: backupData['media'] is Map,
        mediaRestoredFiles: backupData['_mediaRestoredFiles'] as int?,
        mediaCategories: _mediaCategoriesFromBackup(backupData),
      );

      return mergeResult;
    } catch (e, stackTrace) {
      if (kDebugMode) {
        debugPrint('[CloudBackup] downloadFromGoogleDrive error: $e');
        debugPrint('[CloudBackup] Stack trace: $stackTrace');
      }
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        progress: null,
        stage: null,
        processedItems: null,
        totalItems: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return null;
    }
  }

  /// Delete backup from Google Drive
  Future<bool> deleteGoogleDriveBackup(String fileId) async {
    state = state.copyWith(
      isLoading: true,
      currentOperation: 'Deleting backup...',
      error: null,
    );

    try {
      final success = await _googleDriveService.deleteBackup(fileId);

      if (success) {
        _ref.invalidate(googleDriveBackupsProvider);
      }

      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        status: success ? CloudBackupStatus.success : CloudBackupStatus.error,
        error: success ? null : 'Failed to delete backup',
      );

      return success;
    } catch (e, stackTrace) {
      debugPrint('[CloudBackup] deleteGoogleDriveBackup error: $e');
      debugPrint('[CloudBackup] Stack trace: $stackTrace');
      state = state.copyWith(
        isLoading: false,
        currentOperation: null,
        error: e.toString(),
        status: CloudBackupStatus.error,
      );
      return false;
    }
  }
}

ImportMode _toImportMode(RestoreMode mode) {
  switch (mode) {
    case RestoreMode.replace:
      return ImportMode.replace;
    case RestoreMode.merge:
      return ImportMode.merge;
    case RestoreMode.addNewOnly:
      return ImportMode.addNewOnly;
  }
}

Set<CloudMediaCategory> _mediaCategoriesFromBackup(
  Map<String, dynamic> backupData,
) {
  final media = backupData['media'];
  if (media is! Map || media['mediaCategories'] is! List) return const {};
  final names = (media['mediaCategories'] as List).whereType<String>().toSet();
  return CloudMediaCategory.values
      .where((category) => names.contains(category.name))
      .toSet();
}
