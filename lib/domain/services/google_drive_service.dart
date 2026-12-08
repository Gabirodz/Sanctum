import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:flutter/foundation.dart';
import 'package:google_sign_in/google_sign_in.dart';
import 'package:googleapis/drive/v3.dart' as drive;
import 'package:extension_google_sign_in_as_googleapis_auth/extension_google_sign_in_as_googleapis_auth.dart';
import 'package:native_tavern/domain/services/encrypted_backup_crypto.dart';

enum GoogleDriveBackupUploadPart { data, media }

/// Google Drive backup info
class GoogleDriveBackupInfo {
  final String id;
  final String name;
  final int size;
  final DateTime createdAt;
  final DateTime? modifiedAt;

  const GoogleDriveBackupInfo({
    required this.id,
    required this.name,
    required this.size,
    required this.createdAt,
    this.modifiedAt,
  });

  Map<String, dynamic> toJson() => {
        'id': id,
        'name': name,
        'size': size,
        'createdAt': createdAt.toIso8601String(),
        'modifiedAt': modifiedAt?.toIso8601String(),
      };

  factory GoogleDriveBackupInfo.fromDriveFile(drive.File file) {
    return GoogleDriveBackupInfo(
      id: file.id ?? '',
      name: file.name ?? 'Unknown',
      size: int.tryParse(file.size ?? '0') ?? 0,
      createdAt: file.createdTime ?? DateTime.now(),
      modifiedAt: file.modifiedTime,
    );
  }
}

/// Service for Google Drive API integration
class GoogleDriveService {
  static final GoogleDriveService instance = GoogleDriveService._();
  String? lastMediaWarning;

  GoogleDriveService._();

  /// Client IDs from config
  ///
  /// IMPORTANT: For macOS/Desktop, you MUST use a "Web application" type
  /// OAuth client ID from Google Cloud Console (NOT Desktop type).
  ///
  /// Steps to create:
  /// 1. Go to Google Cloud Console -> APIs & Services -> Credentials
  /// 2. Create OAuth client ID -> Select "Web application"
  /// 3. Add authorized redirect URI: http://localhost
  /// 4. Use the generated Client ID here
  ///
  /// Desktop type OAuth clients require client_secret which is not supported.
  static String? _configuredWebClientId;
  static const _defaultWebClientId =
      '1077961567755-p0khm1rtqf9d16mjp1ckccb17nc8qlef.apps.googleusercontent.com';
  static const _iosClientId =
      '1077961567755-u0fmbqpg1j94kn3nt0sq7v9ehfalc80g.apps.googleusercontent.com';

  /// Set the web client ID at runtime (useful for loading from config)
  static void setWebClientId(String clientId) {
    _configuredWebClientId = clientId;
  }

  static String get webClientId =>
      _configuredWebClientId ?? _defaultWebClientId;

  /// Folder name in Google Drive for backups
  static const _backupFolderName = 'NativeTavern Backups';

  GoogleSignIn? _googleSignIn;
  GoogleSignInAccount? _currentUser;
  drive.DriveApi? _driveApi;
  String? _backupFolderId;

  /// Initialize Google Sign-In
  GoogleSignIn _getGoogleSignIn() {
    if (_googleSignIn != null) return _googleSignIn!;

    if (Platform.isIOS) {
      // iOS uses iOS client ID, configured in Info.plist
      _googleSignIn = GoogleSignIn(
        scopes: [
          'email',
          drive.DriveApi.driveFileScope,
        ],
      );
    } else if (Platform.isMacOS) {
      // macOS also uses iOS type OAuth client ID (Apple platforms share the same type)
      // The iOS client ID must be configured with the app's Bundle ID
      _googleSignIn = GoogleSignIn(
        clientId: _iosClientId,
        scopes: [
          'email',
          drive.DriveApi.driveFileScope,
        ],
      );
    } else if (Platform.isAndroid) {
      _googleSignIn = GoogleSignIn(
        serverClientId: webClientId,
        scopes: [
          'email',
          drive.DriveApi.driveFileScope,
        ],
      );
    } else {
      _googleSignIn = GoogleSignIn(
        scopes: [
          'email',
          drive.DriveApi.driveFileScope,
        ],
      );
    }

    return _googleSignIn!;
  }

  /// Check if user is signed in
  bool get isSignedIn => _currentUser != null;

  /// Get current user email
  String? get currentUserEmail => _currentUser?.email;

  /// Get current user display name
  String? get currentUserDisplayName => _currentUser?.displayName;

  /// Get current user photo URL
  String? get currentUserPhotoUrl => _currentUser?.photoUrl;

  /// Sign in to Google
  Future<bool> signIn() async {
    try {
      final googleSignIn = _getGoogleSignIn();

      // Try silent sign in first
      _currentUser = await googleSignIn.signInSilently();

      // If silent sign in failed, do interactive sign in
      _currentUser ??= await googleSignIn.signIn();

      if (_currentUser == null) {
        if (kDebugMode) {
          debugPrint('GoogleDriveService: Sign in cancelled');
        }
        return false;
      }

      if (kDebugMode) {
        debugPrint('GoogleDriveService: Signed in (account redacted)');
      }

      // Initialize Drive API
      await _initDriveApi();

      return true;
    } catch (e) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Sign in error: $e');
      }
      _currentUser = null;
      _driveApi = null;
      _backupFolderId = null;
      rethrow;
    }
  }

  /// Try silent sign in only (no UI) - used for auto-login on page load
  /// Returns true if successfully signed in silently, false otherwise
  Future<bool> trySilentSignIn() async {
    try {
      final googleSignIn = _getGoogleSignIn();

      // Only try silent sign in, don't show UI
      _currentUser = await googleSignIn.signInSilently();

      if (_currentUser == null) {
        if (kDebugMode) {
          debugPrint(
              'GoogleDriveService: Silent sign in failed - no cached credentials');
        }
        return false;
      }

      if (kDebugMode) {
        debugPrint(
            'GoogleDriveService: Silently signed in (account redacted)');
      }

      // Initialize Drive API
      await _initDriveApi();

      return true;
    } catch (e) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Silent sign in error: $e');
      }
      return false;
    }
  }

  /// Sign out from Google
  Future<void> signOut() async {
    try {
      // Only touch the native GoogleSignIn channel when a session or client
      // was actually initialized, and bound it with a timeout so vault wipe
      // can never stall waiting on Play Services.
      if (_googleSignIn != null || _currentUser != null || _driveApi != null) {
        await _getGoogleSignIn()
            .signOut()
            .timeout(const Duration(seconds: 3));
      }
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Signed out');
      }
    } catch (e) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Sign out error: $e');
      }
    } finally {
      _currentUser = null;
      _driveApi = null;
      _backupFolderId = null;
    }
  }

  /// Initialize Drive API client
  Future<void> _initDriveApi() async {
    if (_currentUser == null) return;

    try {
      final httpClient = await _getGoogleSignIn().authenticatedClient();
      if (httpClient == null) {
        throw StateError('Failed to initialize Google Drive authentication');
      }

      _driveApi = drive.DriveApi(httpClient);
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Drive API initialized');
      }

      // Get or create backup folder
      final folderId = await _getOrCreateBackupFolder();
      if (folderId == null) {
        throw StateError('Failed to initialize the Google Drive backup folder');
      }
    } catch (e) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Drive API init error: $e');
      }
      _driveApi = null;
      rethrow;
    }
  }

  /// Get or create the backup folder in Google Drive
  Future<String?> _getOrCreateBackupFolder() async {
    if (_driveApi == null) return null;
    if (_backupFolderId != null) return _backupFolderId;

    try {
      // Search for existing folder
      final query =
          "name='$_backupFolderName' and mimeType='application/vnd.google-apps.folder' and trashed=false";
      final response = await _driveApi!.files.list(
        q: query,
        spaces: 'drive',
        $fields: 'files(id, name)',
      );

      if (response.files != null && response.files!.isNotEmpty) {
        _backupFolderId = response.files!.first.id;
        if (kDebugMode) {
          debugPrint('GoogleDriveService: Found backup folder: $_backupFolderId');
        }
        return _backupFolderId;
      }

      // Create new folder
      final folder = drive.File()
        ..name = _backupFolderName
        ..mimeType = 'application/vnd.google-apps.folder';

      final createdFolder = await _driveApi!.files.create(folder);
      _backupFolderId = createdFolder.id;
      if (kDebugMode) {
        debugPrint(
            'GoogleDriveService: Created backup folder: $_backupFolderId');
      }

      return _backupFolderId;
    } catch (e) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Get/create folder error: $e');
      }
      rethrow;
    }
  }

  /// List all backups in Google Drive
  Future<List<GoogleDriveBackupInfo>> listBackups() async {
    if (_driveApi == null) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Drive API not initialized');
      }
      return [];
    }

    try {
      final folderId = await _getOrCreateBackupFolder();
      if (folderId == null) return [];

      final query =
          "'$folderId' in parents and trashed=false and name contains '.ntb'";
      final response = await _driveApi!.files.list(
        q: query,
        spaces: 'drive',
        orderBy: 'modifiedTime desc',
        $fields: 'files(id, name, size, createdTime, modifiedTime)',
      );

      if (response.files == null) return [];

      return response.files!
          .map((f) => GoogleDriveBackupInfo.fromDriveFile(f))
          .toList();
    } catch (e) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: List backups error: $e');
      }
      return [];
    }
  }

  /// Upload an encrypted `.ntb` backup and its optional encrypted `.ntm`
  /// media sidecar (R4 / R11). Refuses to upload plaintext files.
  Future<GoogleDriveBackupInfo?> uploadBackupFiles({
    required File dataFile,
    File? mediaFile,
    void Function(double progress)? onProgress,
    void Function(GoogleDriveBackupUploadPart part)? onPartChanged,
  }) async {
    lastMediaWarning = null;
    if (_driveApi == null) return null;
    try {
      final folderId = await _getOrCreateBackupFolder();
      if (folderId == null) return null;
      onPartChanged?.call(GoogleDriveBackupUploadPart.data);
      onProgress?.call(0);
      final dataBytes = await dataFile.readAsBytes();
      if (!EncryptedBackupCrypto.isEncryptedBackupEnvelope(
        utf8.decode(dataBytes, allowMalformed: true),
      )) {
        throw const FormatException(
          'Refusing to upload unencrypted backup to Google Drive.',
        );
      }
      final uploaded = await _uploadBytes(
        folderId: folderId,
        fileName: dataFile.uri.pathSegments.last,
        mimeType: 'application/json',
        bytes: dataBytes,
      );
      onProgress?.call(mediaFile == null ? 1 : 0.7);
      if (mediaFile != null) {
        try {
          onPartChanged?.call(GoogleDriveBackupUploadPart.media);
          final mediaBytes = await mediaFile.readAsBytes();
          if (!EncryptedBackupCrypto.isEncryptedMediaEnvelope(
            Uint8List.fromList(mediaBytes),
          )) {
            throw const FormatException(
              'Refusing to upload unencrypted media sidecar to Google Drive.',
            );
          }
          await _uploadBytes(
            folderId: folderId,
            fileName: mediaFile.uri.pathSegments.last,
            mimeType: 'application/octet-stream',
            bytes: mediaBytes,
          );
        } catch (error) {
          if (kDebugMode) {
            debugPrint('GoogleDriveService: Optional media upload error: $error');
          }
          lastMediaWarning =
              'The data backup succeeded, but media upload failed.';
        }
      }
      onProgress?.call(1);
      return GoogleDriveBackupInfo.fromDriveFile(uploaded);
    } catch (error) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Backup file upload error: $error');
      }
      return null;
    }
  }

  Future<drive.File> _uploadBytes({
    required String folderId,
    required String fileName,
    required String mimeType,
    required List<int> bytes,
  }) {
    final metadata = drive.File()
      ..name = fileName
      ..parents = [folderId]
      ..mimeType = mimeType;
    return _driveApi!.files.create(
      metadata,
      uploadMedia: drive.Media(Stream.value(bytes), bytes.length),
      $fields: 'id, name, size, createdTime, modifiedTime',
    );
  }

  /// Download backup from Google Drive
  Future<Map<String, dynamic>?> downloadBackup({
    required String fileId,
    void Function(double progress)? onProgress,
  }) async {
    if (_driveApi == null) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Drive API not initialized');
      }
      return null;
    }

    try {
      onProgress?.call(0.0);

      // Download file
      final response = await _driveApi!.files.get(
        fileId,
        downloadOptions: drive.DownloadOptions.fullMedia,
      ) as drive.Media;

      onProgress?.call(0.5);

      // Read content with hard upper bound (R12 / R24).
      final bytes = BytesBuilder(copy: false);
      var totalBytes = 0;
      await for (final chunk in response.stream) {
        totalBytes += chunk.length;
        if (totalBytes > EncryptedBackupCrypto.maxJsonEnvelopeBytes) {
          throw const FormatException(
            'Downloaded backup exceeds maximum allowed size.',
          );
        }
        bytes.add(chunk);
      }

      final content = utf8.decode(bytes.takeBytes());
      final data = jsonDecode(content) as Map<String, dynamic>;

      onProgress?.call(1.0);

      if (kDebugMode) {
        debugPrint('GoogleDriveService: Downloaded backup from: $fileId');
      }
      return data;
    } catch (e) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Download error: $e');
      }
      return null;
    }
  }

  /// Downloads the optional media file linked by the JSON backup metadata.
  Future<List<int>?> downloadCompanionMedia({
    required String backupFileId,
    required String fileName,
  }) async {
    if (_driveApi == null || fileName.contains("'")) return null;
    try {
      final backup = await _driveApi!.files.get(
        backupFileId,
        $fields: 'parents',
      ) as drive.File;
      final parents = backup.parents;
      final parentId =
          parents == null || parents.isEmpty ? null : parents.first;
      if (parentId == null) return null;
      final response = await _driveApi!.files.list(
        q: "'$parentId' in parents and trashed=false and name='$fileName'",
        spaces: 'drive',
        $fields: 'files(id)',
      );
      final files = response.files;
      final companionId =
          files == null || files.isEmpty ? null : files.first.id;
      if (companionId == null) return null;
      final media = await _driveApi!.files.get(
        companionId,
        downloadOptions: drive.DownloadOptions.fullMedia,
      ) as drive.Media;
      final bytes = BytesBuilder(copy: false);
      var totalBytes = 0;
      await for (final chunk in media.stream) {
        totalBytes += chunk.length;
        if (totalBytes > EncryptedBackupCrypto.maxMediaEnvelopeBytes) {
          throw const FormatException(
            'Downloaded media sidecar exceeds maximum allowed size.',
          );
        }
        bytes.add(chunk);
      }
      return bytes.takeBytes();
    } catch (error) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Media download error: $error');
      }
      return null;
    }
  }

  /// Delete backup from Google Drive
  Future<bool> deleteBackup(String fileId) async {
    if (_driveApi == null) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Drive API not initialized');
      }
      return false;
    }

    try {
      try {
        final backup = await _driveApi!.files.get(
          fileId,
          $fields: 'name, parents',
        ) as drive.File;
        final name = backup.name;
        final parents = backup.parents;
        final parentId =
            parents == null || parents.isEmpty ? null : parents.first;
        if (name != null &&
            parentId != null &&
            name.endsWith('.ntb') &&
            !name.contains("'") &&
            !name.contains('\\') &&
            !parentId.contains("'") &&
            !parentId.contains('\\')) {
          final mediaName = '${name.substring(0, name.length - 4)}.ntm';
          final companions = await _driveApi!.files.list(
            q: "'$parentId' in parents and trashed=false and name='$mediaName'",
            spaces: 'drive',
            $fields: 'files(id, name)',
          );
          for (final companion in companions.files ?? const <drive.File>[]) {
            if (companion.id != null && companion.name == mediaName) {
              await _driveApi!.files.delete(companion.id!);
            }
          }
        }
      } catch (error) {
        if (kDebugMode) {
          debugPrint('GoogleDriveService: Optional media delete error: $error');
        }
      }
      await _driveApi!.files.delete(fileId);
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Deleted backup: $fileId');
      }
      return true;
    } catch (e) {
      if (kDebugMode) {
        debugPrint('GoogleDriveService: Delete error: $e');
      }
      return false;
    }
  }

  /// Get total backup size
  Future<int> getTotalBackupSize() async {
    final backups = await listBackups();
    return backups.fold<int>(0, (sum, b) => sum + b.size);
  }
}
